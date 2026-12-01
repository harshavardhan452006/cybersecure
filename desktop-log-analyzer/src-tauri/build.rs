fn main() {
    #[cfg(windows)]
    {
        // Compile Tauri's icon/version resources for bin targets without embedding
        // the RT_MANIFEST inside resource.lib, then embed the Common Controls v6
        // manifest across all linked executables (including unit-test binaries)
        // so Windows loads comctl32 v6 (TaskDialogIndirect / SetWindowSubclass).
        let attributes = tauri_build::Attributes::new().windows_attributes(
            tauri_build::WindowsAttributes::new_without_app_manifest(),
        );
        if let Err(err) = tauri_build::try_build(attributes) {
            panic!("failed to run tauri-build: {err:#}");
        }

        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let manifest_path = std::path::Path::new(&out_dir).join("common-controls-v6.manifest");
            let manifest_xml = r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
</assembly>
"#;
            std::fs::write(&manifest_path, manifest_xml)
                .expect("failed to write Common Controls v6 manifest");
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
            println!(
                "cargo:rustc-link-arg=/MANIFESTINPUT:{}",
                manifest_path.display()
            );
        }
    }

    #[cfg(not(windows))]
    {
        tauri_build::build();
    }
}
