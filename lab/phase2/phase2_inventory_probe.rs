//! Lab-only wrapper of the same Inventory::scan entry point as the release CLI.
#[path = "phase2_lab/metrics.rs"]
mod metrics;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 2 && args[0] == "inventory" && args[1] == "qfe-worker" {
        return Ok(crystal_agent::Inventory::qfe_worker()?);
    }
    let [command, verb, flag, directory] = args.as_slice() else {
        return Err("inventory scan --output-dir <directory> required".into());
    };
    if command != "inventory" || verb != "scan" || flag != "--output-dir" {
        return Err("inventory scan --output-dir <directory> required".into());
    }
    let qfe = crystal_agent::Inventory::scan_with_qfe_metrics(std::path::Path::new(directory))?;
    let own = metrics::read();
    // The sum of both process peaks is an upper bound on their concurrent working set.
    let cpu_ms = own["cpu_ms"].as_f64().zip(qfe.cpu_ms).map(|(a, b)| a + b);
    let peak_bytes = own["peak_bytes"].as_u64().zip(qfe.peak_bytes).map(|(a, b)| a + b as u64);
    println!("phase2_inventory_metrics={}", serde_json::json!({
        "cpu_ms": cpu_ms, "peak_bytes": peak_bytes, "qfe_cpu_ms": qfe.cpu_ms,
        "qfe_peak_bytes": qfe.peak_bytes, "qfe_failure_stage": qfe.failure_stage
    }));
    Ok(())
}
