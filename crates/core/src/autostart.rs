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

const SHELL_FILE_KEY: &str = r"HKCU\Software\Classes\*\shell\Tele2DriveUpload";
const SHELL_DIR_KEY: &str = r"HKCU\Software\Classes\Directory\shell\Tele2DriveUpload";

/// Register or unregister "Upload to Tele2Drive" in Windows Explorer right-click menu
/// (current user HKCU, no administrator privileges required).
pub fn set_explorer_context_menu(enabled: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const REG_EXE: &str = r"C:\Windows\System32\reg.exe";

        if enabled {
            let exe = std::env::current_exe()?;
            let exe_path = exe.display().to_string();
            let cmd_val = format!("\"{exe_path}\" --upload \"%1\"");
            let icon_val = format!("\"{exe_path}\",0");

            for base_key in [SHELL_FILE_KEY, SHELL_DIR_KEY] {
                let cmd_key = format!(r"{base_key}\command");
                let s1 = Command::new(REG_EXE)
                    .args(["add", base_key, "/ve", "/t", "REG_SZ", "/d", "Upload to Tele2Drive", "/f"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()?;
                let s2 = Command::new(REG_EXE)
                    .args(["add", base_key, "/v", "Icon", "/t", "REG_SZ", "/d", &icon_val, "/f"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()?;
                let s3 = Command::new(REG_EXE)
                    .args(["add", &cmd_key, "/ve", "/t", "REG_SZ", "/d", &cmd_val, "/f"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()?;
                if !s1.success() || !s2.success() || !s3.success() {
                    return Err(CoreError::Config(
                        "failed to register Windows Explorer context menu".into(),
                    ));
                }
            }
        } else {
            for base_key in [SHELL_FILE_KEY, SHELL_DIR_KEY] {
                let _ = Command::new(REG_EXE)
                    .args(["delete", base_key, "/f"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = enabled;
        Ok(())
    }
}

pub fn is_explorer_context_menu_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new(r"C:\Windows\System32\reg.exe")
            .args(["query", SHELL_FILE_KEY])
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
