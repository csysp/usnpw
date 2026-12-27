fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Tests find controls by their accessible names, which needs debug info.
    let testing = std::env::var("PROFILE").is_ok_and(|profile| profile != "release");
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".to_owned()).with_debug_info(testing);
    Ok(slint_build::compile_with_config("ui/app.slint", config)?)
}
