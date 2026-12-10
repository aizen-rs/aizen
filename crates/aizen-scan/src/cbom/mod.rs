//! Streaming export of scan observations as CycloneDX 1.6 CBOM JSON.

mod model;

use std::{
    fs::File,
    io::{self, Seek, Write},
};

use serde::Serialize;
use thiserror::Error;

use crate::{ScanOutcome, ScanReport};
use model::{Observation, Property};

/// Default on-disk budget for dependency records, including delimiters.
pub const DEFAULT_DEPENDENCY_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CbomError {
    #[error("CBOM I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("CBOM serialization failed: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("CBOM dependencies exceed the temporary file limit of {limit} bytes")]
    DependencyLimit { limit: u64 },
    #[error("CBOM writer encountered an earlier error")]
    WriteFailed,
}

/// Writes components as reports arrive and replays dependency records at finish.
/// The unnamed temporary file is released on completion or drop.
pub struct CbomWriter<W> {
    output: W,
    dependencies: File,
    dependency_bytes: u64,
    dependency_limit: u64,
    successes: u64,
    failures: u64,
    write_failed: bool,
}

impl<W: Write> CbomWriter<W> {
    pub fn new(output: W) -> Result<Self, CbomError> {
        Self::with_dependency_limit(output, DEFAULT_DEPENDENCY_LIMIT)
    }

    /// Set the maximum length of the dependency spool in bytes.
    pub fn with_dependency_limit(output: W, limit: u64) -> Result<Self, CbomError> {
        Self::start(output, tempfile::tempfile()?, limit)
    }

    fn start(mut output: W, dependencies: File, limit: u64) -> Result<Self, CbomError> {
        output.write_all(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":["#,
        )?;
        Ok(Self {
            output,
            dependencies,
            dependency_bytes: 0,
            dependency_limit: limit,
            successes: 0,
            failures: 0,
            write_failed: false,
        })
    }

    /// Add one completed scan report. Failures contribute only to the metadata count.
    pub fn write_report(&mut self, report: &ScanReport) -> Result<(), CbomError> {
        if self.write_failed {
            return Err(CbomError::WriteFailed);
        }

        let ScanOutcome::Success {
            evidence,
            risk,
            certificate_trust,
            ..
        } = &report.outcome
        else {
            self.failures += 1;
            return Ok(());
        };

        self.write_failed = true;
        let observation =
            Observation::new(self.successes, report, evidence, *risk, *certificate_trust);
        if let Some(dependency) = &observation.dependencies {
            self.write_dependency(dependency)?;
        }
        for (index, component) in observation.components.iter().enumerate() {
            if self.successes != 0 || index != 0 {
                self.output.write_all(b",")?;
            }
            serde_json::to_writer(&mut self.output, component)?;
        }
        self.successes += 1;
        self.write_failed = false;
        Ok(())
    }

    fn write_dependency(&mut self, dependency: &model::Dependency) -> Result<(), CbomError> {
        // A dependency here contains only one fixed-size pair of child references.
        let json = serde_json::to_vec(dependency)?;
        let comma = u64::from(self.dependency_bytes != 0);
        let required = json.len() as u64 + comma;
        if required > self.dependency_limit - self.dependency_bytes {
            return Err(CbomError::DependencyLimit {
                limit: self.dependency_limit,
            });
        }
        if comma != 0 {
            self.dependencies.write_all(b",")?;
        }
        self.dependencies.write_all(&json)?;
        self.dependency_bytes += required;
        Ok(())
    }

    /// Finish and flush the document. Discard the destination if this returns an error.
    pub fn finish(mut self) -> Result<(), CbomError> {
        if self.write_failed {
            return Err(CbomError::WriteFailed);
        }

        self.output.write_all(br#"],"dependencies":["#)?;
        self.dependencies.rewind()?;
        io::copy(&mut self.dependencies, &mut self.output)?;
        self.output.write_all(br#"],"metadata":"#)?;
        #[derive(Serialize)]
        struct Metadata<'a> {
            properties: [Property<'a>; 2],
        }
        serde_json::to_writer(
            &mut self.output,
            &Metadata {
                properties: [
                    Property::new("aizen:scan:success-count", self.successes.to_string()),
                    Property::new("aizen:scan:failure-count", self.failures.to_string()),
                ],
            },
        )?;
        self.output.write_all(b"}\n")?;
        self.output.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_is_unlinked_on_success_and_output_failure() {
        let directory = tempfile::tempdir().unwrap();

        CbomWriter::start(
            Vec::new(),
            tempfile::tempfile_in(directory.path()).unwrap(),
            1,
        )
        .unwrap()
        .finish()
        .unwrap();
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);

        let mut fail_after_header = [0; 80];
        let writer = CbomWriter::start(
            io::Cursor::new(&mut fail_after_header[..]),
            tempfile::tempfile_in(directory.path()).unwrap(),
            1,
        )
        .unwrap();
        assert!(matches!(writer.finish(), Err(CbomError::Io(_))));
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    }
}
