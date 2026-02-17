use anyhow::{Context as _, anyhow};
use aya_build::Toolchain;

fn main() -> anyhow::Result<()> {
    let mut feats: Vec<&'static str> = Vec::new();
    if std::env::var("CARGO_FEATURE_EBPF_STATS").is_ok() {
        feats.push("stats");
    }
    println!("cargo:warning=ebpf features = {:?}", feats);

    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;

    let ebpf_package = packages
        .into_iter()
        .find(|p| p.name == "syn-guard-ebpf")
        .ok_or_else(|| anyhow!("syn-guard-ebpf package not found"))?;

    let aya_pkg = aya_build::Package {
        name: ebpf_package.name.as_str(),
        root_dir: ebpf_package
            .manifest_path
            .parent()
            .ok_or_else(|| anyhow!("no parent for {}", ebpf_package.manifest_path))?
            .as_str(),
        features: &feats,
        ..Default::default()
    };

    aya_build::build_ebpf([aya_pkg], Toolchain::default())
}
