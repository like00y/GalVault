/// 仅供 MockSandboxProvider 使用的 PE 头夹具，内容由测试标记区分，不执行。
pub fn guest_agent_pe_fixture(marker: &[u8]) -> Vec<u8> {
    pe_machine_fixture(0x8664, marker)
}

pub fn pe_machine_fixture(machine: u16, marker: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 512];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
    bytes[64..68].copy_from_slice(b"PE\0\0");
    bytes[68..70].copy_from_slice(&machine.to_le_bytes());
    bytes[70..72].copy_from_slice(&1u16.to_le_bytes());
    bytes[84..86].copy_from_slice(&240u16.to_le_bytes());
    bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
    bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes.extend_from_slice(marker);
    bytes
}
use std::fs;
use std::path::PathBuf;

use galvault_core::{
    AGENT_STATUS_FILENAME, AgentLifecycleState, AgentPhase, AgentStatusReceipt,
    LAUNCH_SPEC_FILENAME, LaunchAction, LaunchSpec, SANDBOX_PROFILE_DIR, SANDBOX_SPEC_DIR,
    SandboxStartConfig,
};

// 部分集成测试仅复用下方的 PE 夹具。
#[allow(dead_code)]
pub fn mock_launch_receipt(config: &SandboxStartConfig) -> (PathBuf, AgentStatusReceipt) {
    let mount = |sandbox_dir| {
        &config
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == sandbox_dir)
            .unwrap()
            .host_folder
    };
    let spec: LaunchSpec = serde_json::from_slice(
        &fs::read(mount(SANDBOX_SPEC_DIR).join(LAUNCH_SPEC_FILENAME)).unwrap(),
    )
    .unwrap();
    let status_dir = match spec.action {
        LaunchAction::PatchArchive { .. } | LaunchAction::PatchInstaller { .. } => {
            r"C:\GalVault\Status"
        }
        _ => SANDBOX_PROFILE_DIR,
    };
    (
        mount(status_dir).join(AGENT_STATUS_FILENAME),
        AgentStatusReceipt {
            session_nonce: spec.session_nonce,
            phase: AgentPhase::LaunchGame,
            state: AgentLifecycleState::GameRunning,
            game_pid: Some(1234),
            exit_code: None,
            started_at_ms: 1,
            updated_at_ms: 2,
            finished_at_ms: None,
            synced_registry_keys: Vec::new(),
            migrated_appdata_dirs: Vec::new(),
            candidate_executables: Vec::new(),
            message: None,
            diagnostics: None,
        },
    )
}

#[allow(dead_code)]
pub fn write_mock_completed(config: &SandboxStartConfig) {
    let (path, mut receipt) = mock_launch_receipt(config);
    receipt.state = AgentLifecycleState::Completed;
    receipt.exit_code = Some(0);
    receipt.finished_at_ms = Some(3);
    fs::write(path, serde_json::to_vec(&receipt).unwrap()).unwrap();
}
