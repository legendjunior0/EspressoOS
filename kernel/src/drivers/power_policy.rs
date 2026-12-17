//! Runtime power policy and ESP32-S3 hardware control exposed through sysfs.
//!
//! ESP32-S3 does not implement the DBROWN_OUT_THRES field found on some other
//! ESP32 targets. Its brownout register exposes an enable bit, but not a 3-bit
//! threshold, so brownout_lvl is rejected rather than writing reserved bits.
//!
//! esp-hal 0.23 applies CPU/APB clock configuration during esp_hal::init. CPU
//! DVFS therefore remains fixed at the boot clock; runtime profiles control the
//! Wi-Fi modem power-save policy.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use crate::prelude::*;

const MODE_POWERSAVE: u8 = 0;
const MODE_BALANCED: u8 = 1;
const MODE_PERFORMANCE: u8 = 2;
const MODE_CUSTOM: u8 = 3;

const WIFI_PS_NONE: u8 = 0;
const WIFI_PS_MINIMUM: u8 = 1;
const WIFI_PS_MAXIMUM: u8 = 2;

const RTC_CNTL_RTC_BROWN_OUT_REG: u32 = 0x6000_80E8;
const BROWN_OUT_DET: u32 = 1 << 31;
const BROWN_OUT_ENA: u32 = 1 << 30;
const BROWN_OUT_CNT_CLR: u32 = 1 << 29;

static POWER_MODE: AtomicU8 = AtomicU8::new(MODE_BALANCED);
static WIFI_PS_ACTIVE: AtomicU8 = AtomicU8::new(WIFI_PS_MINIMUM);

static HAS_LAST_READ: AtomicBool = AtomicBool::new(false);
static LAST_READ_ADDR: AtomicU32 = AtomicU32::new(0);
static LAST_READ_VALUE: AtomicU32 = AtomicU32::new(0);
static HAS_LAST_WRITE: AtomicBool = AtomicBool::new(false);
static LAST_WRITE_ADDR: AtomicU32 = AtomicU32::new(0);
static LAST_WRITE_VALUE: AtomicU32 = AtomicU32::new(0);

fn require_root() -> KResult<()> {
    if crate::scheduler::process::caller_creds().0 == 0 {
        Ok(())
    } else {
        Err(KError::PermissionDenied)
    }
}

fn mode_name(mode: u8) -> &'static str {
    match mode {
        MODE_POWERSAVE => "powersave",
        MODE_BALANCED => "balanced",
        MODE_PERFORMANCE => "performance",
        _ => "custom",
    }
}

fn wifi_ps_name(mode: u8) -> &'static str {
    match mode {
        WIFI_PS_NONE => "0 (disabled)",
        WIFI_PS_MINIMUM => "1 (minimum)",
        WIFI_PS_MAXIMUM => "2 (maximum)",
        _ => "unknown",
    }
}

pub fn status() -> String {
    let brownout = unsafe {
        core::ptr::read_volatile(RTC_CNTL_RTC_BROWN_OUT_REG as *const u32)
    };
    let mode = POWER_MODE.load(Ordering::Acquire);
    let wifi_ps = WIFI_PS_ACTIVE.load(Ordering::Acquire);
    let mut out = alloc::format!(
        "mode: {}\n\
         cpu_freq_mhz: 240 (fixed at boot)\n\
         apb_freq_mhz: 80 (fixed at boot)\n\
         xtal_freq_mhz: 40\n\
         cpu_dvfs: unavailable (clock configuration is fixed by esp-hal)\n\
         wifi_ps: {}\n\
         brownout_en: {}\n\
         brownout_detected: {}\n\
         brownout_lvl: unsupported_on_esp32s3\n\
         brownout_register: {:#010x}\n",
        mode_name(mode),
        wifi_ps_name(wifi_ps),
        if brownout & BROWN_OUT_ENA != 0 { 1 } else { 0 },
        if brownout & BROWN_OUT_DET != 0 { 1 } else { 0 },
        brownout
    );

    if HAS_LAST_READ.load(Ordering::Acquire) {
        out.push_str(&alloc::format!(
            "last_reg_read: {:#010x}={:#010x}\n",
            LAST_READ_ADDR.load(Ordering::Relaxed),
            LAST_READ_VALUE.load(Ordering::Relaxed)
        ));
    } else {
        out.push_str("last_reg_read: none\n");
    }

    if HAS_LAST_WRITE.load(Ordering::Acquire) {
        out.push_str(&alloc::format!(
            "last_reg_write: {:#010x}={:#010x}\n",
            LAST_WRITE_ADDR.load(Ordering::Relaxed),
            LAST_WRITE_VALUE.load(Ordering::Relaxed)
        ));
    } else {
        out.push_str("last_reg_write: none\n");
    }

    out.push_str(
        "controls: mode=powersave|balanced|performance, wifi_ps=0|1|2, \
         brownout_en=0|1, brownout_lvl=0..7 (unsupported), \
         reg_read=ADDRESS, reg_write=ADDRESS,VALUE\n",
    );
    out
}

/// Called only after WifiController::set_power_saving succeeds.
pub fn set_wifi_ps_applied(mode: u8) {
    if mode <= WIFI_PS_MAXIMUM {
        WIFI_PS_ACTIVE.store(mode, Ordering::Release);
    }
}

fn set_mode(mode: u8) -> KResult<()> {
    let wifi_ps = match mode {
        MODE_POWERSAVE => WIFI_PS_MAXIMUM,
        MODE_BALANCED => WIFI_PS_MINIMUM,
        MODE_PERFORMANCE => WIFI_PS_NONE,
        _ => return Err(KError::InvalidArgument),
    };
    crate::drivers::wifi::request_power_save(wifi_ps)?;
    POWER_MODE.store(mode, Ordering::Release);
    Ok(())
}

fn parse_u32(value: &str) -> KResult<u32> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| KError::InvalidArgument)
    } else {
        value.parse::<u32>().map_err(|_| KError::InvalidArgument)
    }
}

// ESP32-S3 TRM v1.8, Table 4.3-3: actual peripheral register pages only.
// Reserved holes, RTC slow memory, and the non-contiguous USB core window are omitted.
const MMIO_REGISTER_RANGES: &[(u32, u32)] = &[
    (0x6000_0000, 0x6000_0FFF), // UART0
    (0x6000_2000, 0x6000_4FFF), // SPI1, SPI0, GPIO
    (0x6000_7000, 0x6000_9FFF), // eFuse, RTC low-power, IO MUX
    (0x6000_F000, 0x6001_0FFF), // I2S0, UART1
    (0x6001_3000, 0x6001_4FFF), // I2C0, UHCI0
    (0x6001_6000, 0x6001_7FFF), // RMT, PCNT
    (0x6001_9000, 0x6001_9FFF), // LEDC
    (0x6001_E000, 0x6002_0FFF), // MCPWM0, TIMG0, TIMG1
    (0x6002_3000, 0x6002_8FFF), // SYSTIMER, SPI2/3, SYSCON, I2C1, SDMMC
    (0x6002_B000, 0x6002_EFFF), // TWAI, MCPWM1, I2S1, UART2
    (0x6003_8000, 0x6003_FFFF), // USB-Serial/JTAG, USB ext, crypto accelerators, GDMA
    (0x6004_0000, 0x6004_1FFF), // ADC, LCD_CAM
    (0x600C_0000, 0x600C_2FFF), // SYSTEM, PMS, interrupt matrix
    (0x600C_C000, 0x600C_CFFF), // XTS_AES
    (0x600D_0000, 0x600D_0FFF), // World controller
];

fn validate_register_address(address: u32) -> KResult<()> {
    if address & 0x3 != 0 {
        return Err(KError::InvalidArgument);
    }
    if MMIO_REGISTER_RANGES.iter().any(|(start, end)| address >= *start && address <= *end) {
        Ok(())
    } else {
        Err(KError::PermissionDenied)
    }
}

fn read_register(address: u32) -> KResult<u32> {
    validate_register_address(address)?;
    let value = unsafe { core::ptr::read_volatile(address as *const u32) };
    LAST_READ_ADDR.store(address, Ordering::Relaxed);
    LAST_READ_VALUE.store(value, Ordering::Relaxed);
    HAS_LAST_READ.store(true, Ordering::Release);
    Ok(value)
}

fn write_register(address: u32, value: u32) -> KResult<()> {
    validate_register_address(address)?;

    // eFuse is one-time programmable; raw writes must never reach its controller.
    if (0x6000_7000..=0x6000_7FFF).contains(&address) {
        return Err(KError::PermissionDenied);
    }

    unsafe { core::ptr::write_volatile(address as *mut u32, value) };
    LAST_WRITE_ADDR.store(address, Ordering::Relaxed);
    LAST_WRITE_VALUE.store(value, Ordering::Relaxed);
    HAS_LAST_WRITE.store(true, Ordering::Release);
    Ok(())
}

fn set_brownout_enabled(enabled: bool) {
    let current = unsafe {
        core::ptr::read_volatile(RTC_CNTL_RTC_BROWN_OUT_REG as *const u32)
    };
    // DET is read-only and CNT_CLR is write-one-to-clear; never echo them back.
    let mut updated = current & !(BROWN_OUT_DET | BROWN_OUT_CNT_CLR | BROWN_OUT_ENA);
    if enabled {
        updated |= BROWN_OUT_ENA;
    }
    unsafe {
        core::ptr::write_volatile(RTC_CNTL_RTC_BROWN_OUT_REG as *mut u32, updated)
    };
}

fn parse_bool(value: &str) -> KResult<bool> {
    match value.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(KError::InvalidArgument),
    }
}

pub fn write_command(buf: &[u8]) -> KResult<usize> {
    require_root()?;
    if buf.is_empty() || buf.len() > 160 {
        return Err(KError::InvalidArgument);
    }

    let raw = core::str::from_utf8(buf).map_err(|_| KError::InvalidArgument)?;
    let command = raw.trim();
    if command.is_empty() {
        return Err(KError::InvalidArgument);
    }
    let (key, value) = command.split_once('=').ok_or(KError::InvalidArgument)?;
    let key = key.trim();
    let value = value.trim();
    if value.is_empty() {
        return Err(KError::InvalidArgument);
    }

    match key {
        "mode" => {
            let mode = match value {
                "powersave" => MODE_POWERSAVE,
                "balanced" => MODE_BALANCED,
                "performance" => MODE_PERFORMANCE,
                _ => return Err(KError::InvalidArgument),
            };
            set_mode(mode)?;
        }
        "wifi_ps" => {
            let mode = value.parse::<u8>().map_err(|_| KError::InvalidArgument)?;
            if mode > WIFI_PS_MAXIMUM {
                return Err(KError::InvalidArgument);
            }
            crate::drivers::wifi::request_power_save(mode)?;
            POWER_MODE.store(MODE_CUSTOM, Ordering::Release);
        }
        "brownout_en" => set_brownout_enabled(parse_bool(value)?),
        "brownout_lvl" => {
            let level = value.parse::<u8>().map_err(|_| KError::InvalidArgument)?;
            if level > 7 {
                return Err(KError::InvalidArgument);
            }
            return Err(KError::NotSupported);
        }
        "reg_read" => {
            let address = parse_u32(value)?;
            let _ = read_register(address)?;
        }
        "reg_write" => {
            let (address, data) = value.split_once(',').ok_or(KError::InvalidArgument)?;
            write_register(parse_u32(address)?, parse_u32(data)?)?;
        }
        _ => return Err(KError::InvalidArgument),
    }

    Ok(buf.len())
}
