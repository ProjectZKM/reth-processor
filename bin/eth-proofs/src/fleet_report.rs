//! Proof reports for the Fleet node agent: one JSON file per finished proof in the
//! directory `FLEET_PROOF_REPORTS` names. The agent reads, forwards and deletes them.
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::warn;

/// Writes the report of block `number`'s proof; no-op when `FLEET_PROOF_REPORTS` is unset
/// or empty. A failure is only logged: reporting never stops proving.
pub fn write(number: u64, ziren: &str, cycles: u64, prove: Duration, succeeded: bool) {
    let Some(dir) = std::env::var_os("FLEET_PROOF_REPORTS").filter(|d| !d.is_empty()) else {
        return;
    };
    if let Err(err) = write_to(Path::new(&dir), number, ziren, cycles, prove, succeeded) {
        warn!(number, %err, "failed to write the Fleet proof report");
    }
}

fn write_to(
    dir: &Path,
    number: u64,
    ziren: &str,
    cycles: u64,
    prove: Duration,
    succeeded: bool,
) -> std::io::Result<()> {
    let finished_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    // A failed block is proved again: its own id keeps the retry's success from being dropped.
    let id = if succeeded {
        format!("block-{number}")
    } else {
        format!("block-{number}-failed-{finished_ms}")
    };
    let report = serde_json::json!({
        "id": id, "program": "reth", "kind": "compressed", "ziren": ziren,
        "state": if succeeded { "succeeded" } else { "failed" }, "cycles": cycles,
        "prove_ms": prove.as_millis() as u64, "finished_ms": finished_ms as u64,
    });
    std::fs::create_dir_all(dir)?;
    // Written under a name the agent ignores, then renamed, so it never reads half a file.
    let tmp = dir.join(format!("{id}.tmp"));
    std::fs::write(&tmp, report.to_string())?;
    std::fs::rename(&tmp, dir.join(format!("{id}.json")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_report() {
        let dir = tempfile::tempdir().unwrap();
        let reports = dir.path().join("reports");
        write_to(&reports, 7, "v2.0.0", 42, Duration::from_millis(1500), true).unwrap();
        let names: Vec<_> = std::fs::read_dir(&reports)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["block-7.json"]);
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(reports.join("block-7.json")).unwrap()).unwrap();
        assert_eq!(report["state"], "succeeded");
        assert_eq!(report["kind"], "compressed");
        assert_eq!(report["cycles"], 42);
        assert_eq!(report["prove_ms"], 1500);
        assert!(report["finished_ms"].as_u64().unwrap() > 0);
    }
}
