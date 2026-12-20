use crate::error::{CoreError, Result};

const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const APP_VALUE_NAME: &str = "Tele2Drive-rs";

/// Enable or disable automatic launch on Windows startup (current user, no admin required).
pub fn set_windows_autostart(enabled: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const REG_EXE: &str = r"C:\Windows\System32\reg.exe";

        if enabled {
            let exe = std::env::current_exe()?;
            let exe_str = format!("\"{}\"", exe.display());
            let status = Command::new(REG_EXE)
                .args([
                    "add",
                    RUN_KEY,
                    "/v",
                    APP_VALUE_NAME,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &exe_str,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()?;
            if !status.success() {
                return Err(CoreError::Config("failed to enable Windows auto-start".into()));
            }
        } else {
            let _ = Command::new(REG_EXE)
                .args(["delete", RUN_KEY, "/v", APP_VALUE_NAME, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = enabled;
        Ok(())
    }
}

pub fn is_windows_autostart_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new(r"C:\Windows\System32\reg.exe")
            .args(["query", RUN_KEY, "/v", APP_VALUE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}
