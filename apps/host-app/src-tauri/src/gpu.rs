//! 宿主机在线显卡自适应检测模块（支持外接 NVIDIA 独显与 Intel 核显的双显卡识别）。
//!
//! 通过 Windows 原生 DXGI `IDXGIFactory1::EnumAdapters1` 枚举**当前物理在线**的显示适配器，
//! 结合系统设备类注册表补充可读驱动版本号，不硬编码任何显卡硬件路径，毫秒级响应热插拔状态。

use galvault_core::GpuMode;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_DESC1, DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_ERROR_NOT_FOUND,
    IDXGIFactory1,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::PCWSTR;

/// 单块在线物理图形适配器信息（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuAdapterInfo {
    pub name: String,
    pub is_discrete: bool,
    pub driver_version: String,
}

/// 宿主机当前 GPU 在线状态汇总（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostGpuStatus {
    pub adapters: Vec<GpuAdapterInfo>,
    pub has_dual_gpu: bool,
    pub recommended_gpu_mode: GpuMode,
}

#[derive(Debug, Clone)]
struct RegistryDisplayDriverEntry {
    driver_desc: String,
    matching_device_id: String,
    driver_version: String,
}

/// 查询宿主机当前在线物理 GPU 列表并生成双显卡自适应建议。
pub fn detect_host_gpu_status() -> Result<HostGpuStatus, String> {
    let reg_entries = read_display_class_driver_versions();
    let adapters = enumerate_dxgi_hardware_adapters(&reg_entries)?;
    Ok(summarize_gpu_status(adapters))
}

/// 根据已检测的适配器列表汇总双显卡标志与推荐渲染策略（纯函数，便于单元测试）。
pub fn summarize_gpu_status(adapters: Vec<GpuAdapterInfo>) -> HostGpuStatus {
    let has_discrete = adapters.iter().any(|a| a.is_discrete);
    let has_integrated = adapters.iter().any(|a| !a.is_discrete);
    let has_dual_gpu = has_discrete && has_integrated;
    let recommended_gpu_mode = if adapters.is_empty() {
        GpuMode::SoftwareOnly
    } else {
        GpuMode::AutoVgpu
    };

    HostGpuStatus {
        adapters,
        has_dual_gpu,
        recommended_gpu_mode,
    }
}

/// 综合 PCI VendorId、适配器名称与独立显存容量识别是否为独立显卡。
pub fn classify_adapter_is_discrete(
    vendor_id: u32,
    adapter_name: &str,
    dedicated_video_memory_bytes: u64,
) -> bool {
    let lower = adapter_name.to_ascii_lowercase();
    const GIB: u64 = 1024 * 1024 * 1024;

    // NVIDIA (0x10DE) 桌面显卡与外接显卡均按独立显卡处理。
    if vendor_id == 0x10DE
        || lower.contains("nvidia")
        || lower.contains("geforce")
        || lower.contains("rtx ")
        || lower.contains("gtx ")
        || lower.contains("quadro")
    {
        return true;
    }

    // Intel (0x8086)：区分 Core Ultra 内置 Intel(R) Arc(TM) Graphics / Iris / UHD 核显 与 Arc A/B 系列独显
    if vendor_id == 0x8086 || lower.contains("intel") {
        if lower.contains("uhd") || lower.contains("iris") || lower.contains("hd graphics") {
            return false;
        }
        // Intel Arc 独立显卡型号通常带有明确的 A3xx/A5xx/A7xx/B5xx/Pro 标识且具备 >= 3 GiB 独立显存
        let has_discrete_arc_sku = lower.contains("arc")
            && (lower.contains(" a3")
                || lower.contains(" a5")
                || lower.contains(" a7")
                || lower.contains(" b5")
                || lower.contains(" pro "));
        return has_discrete_arc_sku && dedicated_video_memory_bytes >= 3 * GIB;
    }

    // AMD (0x1002)：区分 Radeon RX / Pro 独显 与 Ryzen 内置 Radeon(TM) Graphics 核显
    if vendor_id == 0x1002 || lower.contains("amd") || lower.contains("radeon") {
        if lower.contains("radeon rx") || lower.contains("radeon pro") {
            return true;
        }
        return dedicated_video_memory_bytes >= 3 * GIB;
    }

    dedicated_video_memory_bytes >= 2 * GIB
}

#[allow(unsafe_code)]
fn enumerate_dxgi_hardware_adapters(
    reg_entries: &[RegistryDisplayDriverEntry],
) -> Result<Vec<GpuAdapterInfo>, String> {
    // SAFETY: `CreateDXGIFactory1` 是标准只读 COM 工厂构造函数，由 `windows` crate 自动管理引用计数释放。
    let factory: IDXGIFactory1 =
        unsafe { CreateDXGIFactory1() }.map_err(|e| format!("初始化 DXGI 工厂失败：{e}"))?;

    collect_hardware_adapters(
        reg_entries,
        // SAFETY: DXGI 工厂有效，按递增索引枚举，直至返回 DXGI_ERROR_NOT_FOUND。
        |index| unsafe { factory.EnumAdapters1(index) },
        // SAFETY: 适配器来自成功的枚举调用，GetDesc1 返回其只读属性。
        |adapter| unsafe { adapter.GetDesc1() },
    )
}

fn collect_hardware_adapters<A>(
    reg_entries: &[RegistryDisplayDriverEntry],
    mut adapter_at: impl FnMut(u32) -> windows::core::Result<A>,
    mut describe: impl FnMut(A) -> windows::core::Result<DXGI_ADAPTER_DESC1>,
) -> Result<Vec<GpuAdapterInfo>, String> {
    let mut adapters = Vec::new();
    for index in 0.. {
        let adapter = match adapter_at(index) {
            Ok(adp) => adp,
            Err(err) if err.code() == DXGI_ERROR_NOT_FOUND => break,
            Err(err) => return Err(format!("枚举 DXGI 显卡适配器 #{index} 失败：{err}")),
        };

        let desc = match describe(adapter) {
            Ok(desc) => desc,
            Err(err) => {
                eprintln!("[GalVault] 警告：读取 DXGI 显卡适配器 #{index} 属性失败，已跳过：{err}");
                continue;
            }
        };

        // 过滤掉软件光栅化设备（如 Microsoft Basic Render Driver）
        if (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0 {
            continue;
        }

        let name = utf16_nul_terminated_to_string(&desc.Description);
        if name.is_empty() {
            continue;
        }

        let is_discrete =
            classify_adapter_is_discrete(desc.VendorId, &name, desc.DedicatedVideoMemory as u64);
        let driver_version = resolve_driver_version(
            &name,
            desc.VendorId,
            desc.DeviceId,
            desc.Revision,
            reg_entries,
        );

        // 按名称与类型去重，避免多路显示输出重复计数
        if !adapters.iter().any(|existing: &GpuAdapterInfo| {
            existing.name == name && existing.is_discrete == is_discrete
        }) {
            adapters.push(GpuAdapterInfo {
                name,
                is_discrete,
                driver_version,
            });
        }
    }

    Ok(adapters)
}

fn resolve_driver_version(
    adapter_name: &str,
    vendor_id: u32,
    device_id: u32,
    revision: u32,
    reg_entries: &[RegistryDisplayDriverEntry],
) -> String {
    let pci_token = format!("ven_{vendor_id:04x}&dev_{device_id:04x}");

    // 优先通过 PCI VEN/DEV 硬件标识精确匹配驱动版本
    if let Some(hit) = reg_entries.iter().find(|e| {
        e.matching_device_id
            .to_ascii_lowercase()
            .contains(&pci_token)
    }) && !hit.driver_version.is_empty()
    {
        return hit.driver_version.clone();
    }

    // 其次按显卡描述名大小写不敏感匹配
    if let Some(hit) = reg_entries
        .iter()
        .find(|e| e.driver_desc.eq_ignore_ascii_case(adapter_name))
        && !hit.driver_version.is_empty()
    {
        return hit.driver_version.clone();
    }

    format!("VEN_{vendor_id:04X}&DEV_{device_id:04X} (Rev {revision:02X})")
}

#[allow(unsafe_code)]
fn read_display_class_driver_versions() -> Vec<RegistryDisplayDriverEntry> {
    const DISPLAY_CLASS_SUBKEY: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";

    let mut entries = Vec::new();
    for idx in 0..32u32 {
        let subkey = format!(r"{DISPLAY_CLASS_SUBKEY}\{idx:04}");
        let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();

        // SAFETY: 以纯只读 `KEY_READ` 打开标准显示适配器类注册表子键，用完立即 `RegCloseKey`。
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide_subkey.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            continue;
        }

        let driver_version = query_reg_sz(hkey, "DriverVersion").unwrap_or_default();
        let driver_desc = query_reg_sz(hkey, "DriverDesc").unwrap_or_default();
        let matching_device_id = query_reg_sz(hkey, "MatchingDeviceId").unwrap_or_default();

        // SAFETY: 关闭刚刚成功打开的注册表句柄。
        let _ = unsafe { RegCloseKey(hkey) };

        if !driver_version.is_empty() {
            entries.push(RegistryDisplayDriverEntry {
                driver_desc,
                matching_device_id,
                driver_version,
            });
        }
    }

    entries
}

#[allow(unsafe_code)]
fn query_reg_sz(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut val_type = REG_SZ;
    let mut byte_len = 0u32;

    // SAFETY: 首次传入空缓冲区查询所需字节长度。
    let probe = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
    };
    if probe != ERROR_SUCCESS || !(2..=4096).contains(&byte_len) {
        return None;
    }

    let u16_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let mut actual_bytes = (u16_len * 2) as u32;

    // SAFETY: 缓冲区 `buf` 容量至少为 `actual_bytes` 字节，由内核填充 UTF-16 字符串。
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut actual_bytes),
        )
    };
    if res != ERROR_SUCCESS {
        return None;
    }

    let valid_u16 = (actual_bytes as usize) / 2;
    Some(utf16_nul_terminated_to_string(&buf[..valid_u16]))
}

fn utf16_nul_terminated_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::E_FAIL;
    use windows::core::Error;

    #[test]
    fn failed_adapter_description_does_not_hide_later_adapters() {
        let mut description = DXGI_ADAPTER_DESC1 {
            VendorId: 0x8086,
            ..Default::default()
        };
        for (unit, value) in description
            .Description
            .iter_mut()
            .zip("Intel Arc".encode_utf16())
        {
            *unit = value;
        }

        let adapters = collect_hardware_adapters(
            &[],
            |index| match index {
                0 | 1 => Ok(index),
                _ => Err(Error::from_hresult(DXGI_ERROR_NOT_FOUND)),
            },
            |index| match index {
                0 => Err(Error::from_hresult(E_FAIL)),
                _ => Ok(description),
            },
        )
        .unwrap();
        assert_eq!(adapters.len(), 1);
        assert_eq!(adapters[0].name, "Intel Arc");
        assert_eq!(
            summarize_gpu_status(adapters).recommended_gpu_mode,
            GpuMode::AutoVgpu
        );
    }
}
