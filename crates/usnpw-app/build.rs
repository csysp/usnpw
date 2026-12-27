fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The icon and details that Windows shows for the file. Only a Windows machine has the tool for this.
    if cfg!(windows) {
        let mut details = winresource::WindowsResource::new();
        details.set_icon("../../packaging/icon.ico").set("ProductName", "USnPw").set("FileDescription", "USnPw");
        details.compile()?;
        println!("cargo::rerun-if-changed=../../packaging/icon.ico");
    }
    // Tests find controls by their accessible names, which needs debug info.
    let testing = std::env::var("PROFILE").is_ok_and(|profile| profile != "release");
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".to_owned()).with_debug_info(testing);
    Ok(slint_build::compile_with_config("ui/app.slint", config)?)
}
