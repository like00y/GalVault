use std::path::Path;

#[path = "src/guest_agent_binary.rs"]
mod guest_agent_binary;
#[allow(dead_code)]
#[path = "src/icon_gen.rs"]
mod icon_gen;

fn main() {
    // 兼容并行开发阶段前端尚未执行 npm build 的场景，确保 ../dist 目录存在
    let _ = std::fs::create_dir_all("../dist");

    const AGENT_RESOURCE: &str = "resources/galvault-guest-agent.exe";
    let bundled_agent = Path::new(AGENT_RESOURCE);
    let resource_dir = Path::new("resources");
    std::fs::create_dir_all(resource_dir).expect("创建 Tauri 资源目录失败");
    println!("cargo:rerun-if-changed={}", resource_dir.display());
    if bundled_agent
        .try_exists()
        .expect("检查内置沙盒守护程序失败")
        || std::env::var("PROFILE").as_deref() == Ok("release")
    {
        guest_agent_binary::validate_guest_agent_binary(bundled_agent)
            .unwrap_or_else(|err| panic!("{err}（打包前请同步至 resources 目录）"));
    } else {
        // 干净检出的开发构建和单测可以省略该资源。正式打包的 beforeBuildCommand 会先生成真实二进制。
        omit_missing_dev_resource(AGENT_RESOURCE);
    }

    // 正式图标由 scripts/build-app-icons.ps1 生成，构建时只补缺失或空文件。
    println!("cargo:rerun-if-changed=icons");
    icon_gen::ensure_app_icons(Path::new("icons")).expect("生成 GalVault 应用高清图标集失败");

    tauri_build::build()
}

#[allow(unsafe_code)]
fn omit_missing_dev_resource(resource: &str) {
    use serde_json::Value;

    let mut config = serde_json::from_str::<Value>(
        &std::env::var("TAURI_CONFIG").unwrap_or_else(|_| "{}".to_string()),
    )
    .expect("解析 TAURI_CONFIG 失败");
    // Tauri 使用 JSON Merge Patch；null 只移除这里指定的资源映射。
    if config["bundle"].is_null() {
        config["bundle"] = serde_json::json!({});
    }
    let bundle = config["bundle"]
        .as_object_mut()
        .expect("TAURI_CONFIG 的 bundle 必须是对象");
    let resources = bundle
        .entry("resources")
        .or_insert_with(|| serde_json::json!({}));
    if let Some(resources) = resources.as_object_mut() {
        resources.insert(resource.to_string(), Value::Null);
    }
    // SAFETY: 构建脚本此时仍在单线程入口，且环境覆写只作用于本构建脚本进程。
    unsafe { std::env::set_var("TAURI_CONFIG", config.to_string()) };
}
