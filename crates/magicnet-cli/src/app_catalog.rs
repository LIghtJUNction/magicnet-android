use crate::{run_bounded_command, App};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::time::Duration;

pub(crate) fn inspect(app: &App) -> Result<Value, &'static str> {
    let jar = app.moddir.join("libexec/network-policy-bridge.jar");
    let m = fs::symlink_metadata(&jar).map_err(|_| "app.catalog_unsupported")?;
    if !m.is_file()
        || m.len() > 4 * 1024 * 1024
        || m.permissions().mode() & 0o022 != 0
        || m.uid() != unsafe { libc::geteuid() }
    {
        return Err("app.catalog_unsafe");
    }
    let mut command = Command::new("/system/bin/app_process");
    command
        .env("CLASSPATH", jar)
        .args(["/system/bin", "io.github.magicnet.AppCatalogBridge"]);
    let output = run_bounded_command(command, Duration::from_secs(15), 512 * 1024)
        .map_err(|_| "app.catalog_unsupported")?;
    if output.timed_out || output.truncated || !output.status.is_some_and(|s| s.success()) {
        return Err("app.catalog_unavailable");
    }
    parse_catalog(&output.stdout)
}

fn parse_catalog(bytes: &[u8]) -> Result<Value, &'static str> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "app.catalog_invalid")?;
    if value["schema"] != 1
        || value["scope"] != "owner_user"
        || !value["packages"].as_array().is_some_and(|items| {
            items.len() <= 4096
                && items.iter().all(|item| {
                    item.as_object().is_some_and(|fields| {
                        fields.keys().all(|key| {
                            matches!(key.as_str(), "packageName" | "appLabel" | "isSystem")
                        })
                    }) && item["packageName"]
                        .as_str()
                        .is_some_and(crate::rules::valid_package_name)
                        && item["appLabel"].as_str().is_some_and(|s| s.len() <= 1024)
                        && item.get("isSystem").is_none_or(Value::is_boolean)
                })
        })
    {
        return Err("app.catalog_invalid");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::parse_catalog;
    use serde_json::json;

    #[test]
    fn keeps_system_flags_and_supports_an_older_bridge_without_them() {
        let mut data = json!({"schema":1,"scope":"owner_user","packages":[
            {"packageName":"com.example.one","appLabel":"one","isSystem":true},
            {"packageName":"com.example.two","appLabel":"two","isSystem":false},
            {"packageName":"com.example.old","appLabel":"old"}
        ]});
        assert_eq!(parse_catalog(data.to_string().as_bytes()).unwrap(), data);
        for invalid in [json!("false"), json!(1), json!(null)] {
            data["packages"][0]["isSystem"] = invalid;
            assert_eq!(
                parse_catalog(data.to_string().as_bytes()),
                Err("app.catalog_invalid")
            );
        }
        data["packages"][0]["isSystem"] = json!(true);
        data["packages"][0]["uid"] = json!(10001);
        assert_eq!(
            parse_catalog(data.to_string().as_bytes()),
            Err("app.catalog_invalid")
        );
    }
}
