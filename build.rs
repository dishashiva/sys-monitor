fn main() {
    println!("cargo:rerun-if-changed=assets/sentinel.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/sentinel.ico")
            .compile()
            .expect("Could not embed the Sentinel executable icon");
    }
}
