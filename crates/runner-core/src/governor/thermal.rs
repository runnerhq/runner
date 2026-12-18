//! Workstation thermal & battery guards (Spec §5.4).
//!
//! Older laptops in a home mesh must not cook or drain themselves on
//! prolonged multi-core builds: past 85°C package temperature the
//! governor throttles to a trickle, and on battery power the node
//! stops taking new jobs until AC returns. All readers take an
//! injected sysfs root (the `topology.rs` fixture pattern) so unit
//! tests never touch the live host.

use std::fs;
use std::path::Path;

/// Engage the thermal throttle at or above this package temp (°C).
pub const THERMAL_THROTTLE_C: f64 = 85.0;
/// Release the throttle once temp drops below this (°C hysteresis).
pub const THERMAL_RELEASE_C: f64 = 78.0;

/// Package-temp zone types, preferred first. Matching is by `type`
/// string, never by zone index (numbering varies per board).
const PACKAGE_ZONE_TYPES: [&str; 7] = [
    "x86_pkg_temp",
    "coretemp",
    "package_id_0",
    "k10temp",
    "cpu-thermal",
    "soc_thermal",
    "msm_thermal",
];

/// hwmon `name` files whose `temp*_input` readings are package-level
/// when no thermal-zone type matched.
const HWMON_NAMES: [&str; 5] = ["k10temp", "coretemp", "amdgpu", "nvme", "acpitz"];

/// Readings colder than this are sensor faults, not a package temp.
const MIN_VALID_MILLIDEGREE: i64 = -40_000;

/// OS thermal-pressure band. `Unknown` (and a missing sensor) does
/// not by itself engage or release the throttle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalState {
    Nominal,
    Fair,
    Serious,
    Critical,
    Unknown,
}

/// `Some(true)` for [`ThermalState::Serious`] and [`ThermalState::Critical`].
/// `Some(false)` for a known cool band. `None` for [`ThermalState::Unknown`].
pub fn thermal_state_throttles(state: ThermalState) -> Option<bool> {
    match state {
        ThermalState::Serious | ThermalState::Critical => Some(true),
        ThermalState::Nominal | ThermalState::Fair => Some(false),
        ThermalState::Unknown => None,
    }
}

/// `Some(true)` when the OS reports a throttle-worthy band.
/// `Some(false)` for a known cool band. `None` when the sensor is
/// missing or reports [`ThermalState::Unknown`].
pub fn os_thermal_throttled() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        thermal_state_throttles(crate::power::macos::read_macos_thermal_state())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Host power source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerState {
    /// On AC (or no battery sensor exists: desktops, VMs, containers).
    Ac,
    /// Running on battery: halt new job intake.
    Discharging,
}

fn celsius_from_millidegree(text: &str) -> Option<f64> {
    let millidegrees: i64 = text.trim().parse().ok()?;
    if millidegrees < MIN_VALID_MILLIDEGREE {
        return None;
    }
    Some(millidegrees as f64 / 1000.0)
}

fn note_max(slot: &mut Option<f64>, sample: f64) {
    *slot = Some(slot.map_or(sample, |current| current.max(sample)));
}

/// Highest CPU package temperature (°C) under a
/// `/sys/class/thermal`-shaped directory. Prefers package-temp zones;
/// falls back to the max across all valid zones. Readings below
/// `-40_000` mC are ignored. `None` when every zone is a dud.
pub fn read_package_temp_c(thermal_root: &Path) -> Option<f64> {
    read_package_temp_roots(thermal_root, None)
}

/// [`read_package_temp_c`] plus an optional `/sys/class/hwmon` tree
/// used when no package zone matched.
pub fn read_package_temp_roots(thermal_root: &Path, hwmon_root: Option<&Path>) -> Option<f64> {
    let mut package_max: Option<f64> = None;
    let mut global_max: Option<f64> = None;
    let mut index = 0u32;
    loop {
        let zone = thermal_root.join(format!("thermal_zone{index}"));
        let temp_path = zone.join("temp");
        if !temp_path.exists() {
            break;
        }
        index += 1;
        let Ok(text) = fs::read_to_string(&temp_path) else {
            continue;
        };
        let Some(celsius) = celsius_from_millidegree(&text) else {
            continue;
        };
        note_max(&mut global_max, celsius);
        let zone_type = fs::read_to_string(zone.join("type"))
            .map(|t| t.trim().to_string())
            .unwrap_or_default();
        if PACKAGE_ZONE_TYPES.contains(&zone_type.as_str()) {
            note_max(&mut package_max, celsius);
        }
    }
    if package_max.is_some() {
        return package_max;
    }
    if let Some(hwmon) = hwmon_root {
        note_hwmon(&mut global_max, hwmon);
    }
    global_max
}

fn note_hwmon(slot: &mut Option<f64>, root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let name = fs::read_to_string(dir.join("name")).unwrap_or_default();
        if !HWMON_NAMES.contains(&name.trim()) {
            continue;
        }
        let Ok(files) = fs::read_dir(&dir) else {
            continue;
        };
        for file in files.flatten() {
            let fname = file.file_name();
            let fname = fname.to_string_lossy();
            if !(fname.starts_with("temp") && fname.ends_with("_input")) {
                continue;
            }
            let Ok(text) = fs::read_to_string(file.path()) else {
                continue;
            };
            if let Some(celsius) = celsius_from_millidegree(&text) {
                note_max(slot, celsius);
            }
        }
    }
}

/// Live host package temperature.
pub fn package_temp_c() -> Option<f64> {
    read_package_temp_roots(
        Path::new("/sys/class/thermal"),
        Some(Path::new("/sys/class/hwmon")),
    )
}

/// Power source under a `/sys/class/power_supply`-shaped directory.
/// Any `BAT*` reporting `Discharging` means battery; anything else
/// (including no battery sensor at all) means AC.
pub fn read_power_state(power_root: &Path) -> PowerState {
    let mut index = 0u32;
    loop {
        // `BAT0`, `BAT1`, ... (some vendors use `battery` — covered below).
        let candidates = [
            power_root.join(format!("BAT{index}")),
            power_root.join(format!("battery{index}")),
        ];
        if candidates.iter().all(|p| !p.join("status").exists()) {
            // No BAT<n> at this index: keep scanning a little further in
            // case numbering is sparse, then stop.
            if index > 3 {
                break;
            }
            index += 1;
            continue;
        }
        for supply in candidates.iter().filter(|p| p.join("status").exists()) {
            if !supply_is_system_battery(supply) {
                continue;
            }
            if let Ok(status) = fs::read_to_string(supply.join("status")) {
                // Only Discharging is battery. Not charging, Charging,
                // Full, and Unknown stay on the AC path.
                if status.trim() == "Discharging" {
                    return PowerState::Discharging;
                }
            }
        }
        index += 1;
    }
    PowerState::Ac
}

/// `type` other than Battery, and `scope` of Device, are not the
/// system battery. A fixture that only writes `status` still counts.
fn supply_is_system_battery(supply: &Path) -> bool {
    if let Ok(kind) = fs::read_to_string(supply.join("type")) {
        if kind.trim() != "Battery" {
            return false;
        }
    }
    if let Ok(scope) = fs::read_to_string(supply.join("scope")) {
        if scope.trim() == "Device" {
            return false;
        }
    }
    true
}

/// Live host power source. Linux reads sysfs. Windows and macOS use
/// their platform readers. Every other target stays on AC.
pub fn power_state() -> PowerState {
    #[cfg(target_os = "linux")]
    {
        read_power_state(Path::new("/sys/class/power_supply"))
    }
    #[cfg(windows)]
    {
        crate::power::windows::read_windows_power_state()
    }
    #[cfg(target_os = "macos")]
    {
        crate::power::macos::read_macos_power_state()
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        PowerState::Ac
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn thermal_fixture(zones: &[(&str, &str)]) -> TempDir {
        let dir = TempDir::new("thermal").unwrap();
        for (i, (kind, temp)) in zones.iter().enumerate() {
            let zone = dir.path().join(format!("thermal_zone{i}"));
            fs::create_dir_all(&zone).unwrap();
            fs::write(zone.join("type"), kind).unwrap();
            fs::write(zone.join("temp"), temp).unwrap();
        }
        dir
    }

    #[test]
    fn os_thermal_bands_map_serious_and_unknown() {
        assert_eq!(thermal_state_throttles(ThermalState::Serious), Some(true));
        assert_eq!(thermal_state_throttles(ThermalState::Critical), Some(true));
        assert_eq!(thermal_state_throttles(ThermalState::Nominal), Some(false));
        assert_eq!(thermal_state_throttles(ThermalState::Fair), Some(false));
        assert_eq!(thermal_state_throttles(ThermalState::Unknown), None);
    }

    #[test]
    fn package_temp_prefers_package_zones() {
        let dir = thermal_fixture(&[("acpitz", "90000"), ("x86_pkg_temp", "81000")]);
        assert_eq!(read_package_temp_c(dir.path()), Some(81.0));
    }

    #[test]
    fn package_temp_falls_back_to_hottest_zone() {
        let dir = thermal_fixture(&[("acpitz", "45000"), ("iwlwifi", "52000")]);
        assert_eq!(read_package_temp_c(dir.path()), Some(52.0));
    }

    #[test]
    fn package_temp_skips_garbage_and_missing() {
        let dir = thermal_fixture(&[("x86_pkg_temp", "not-a-number")]);
        assert_eq!(read_package_temp_c(dir.path()), None);
        let empty = TempDir::new("thermal-empty").unwrap();
        assert_eq!(read_package_temp_c(empty.path()), None);
    }

    #[test]
    fn package_temp_ignores_readings_below_minus_forty() {
        let dir = thermal_fixture(&[("acpitz", "-41000"), ("iwlwifi", "52000")]);
        assert_eq!(read_package_temp_c(dir.path()), Some(52.0));
        let duds = thermal_fixture(&[("acpitz", "-41000"), ("iwlwifi", "-50000")]);
        assert_eq!(read_package_temp_c(duds.path()), None);
    }

    #[test]
    fn hwmon_k10temp_is_used_when_zones_do_not_match() {
        let thermal = TempDir::new("thermal-hwmon").unwrap();
        let zone = thermal.path().join("thermal_zone0");
        fs::create_dir_all(&zone).unwrap();
        fs::write(zone.join("type"), "iwlwifi").unwrap();
        fs::write(zone.join("temp"), "-41000").unwrap();
        let hwmon = TempDir::new("hwmon").unwrap();
        let chip = hwmon.path().join("hwmon0");
        fs::create_dir_all(&chip).unwrap();
        fs::write(chip.join("name"), "k10temp\n").unwrap();
        fs::write(chip.join("temp1_input"), "61000").unwrap();
        assert_eq!(
            read_package_temp_roots(thermal.path(), Some(hwmon.path())),
            Some(61.0)
        );
    }

    fn power_fixture(statuses: &[(&str, &str)]) -> TempDir {
        let dir = TempDir::new("power").unwrap();
        for (name, status) in statuses {
            let supply = dir.path().join(name);
            fs::create_dir_all(&supply).unwrap();
            fs::write(supply.join("status"), status).unwrap();
        }
        dir
    }

    #[test]
    fn discharging_battery_halts_intake() {
        let dir = power_fixture(&[("BAT0", "Discharging\n")]);
        assert_eq!(read_power_state(dir.path()), PowerState::Discharging);
        // Second battery pack discharging also counts.
        let dir = power_fixture(&[("BAT0", "Full\n"), ("BAT1", "Discharging\n")]);
        assert_eq!(read_power_state(dir.path()), PowerState::Discharging);
    }

    #[test]
    fn charging_or_absent_battery_means_ac() {
        let dir = power_fixture(&[("BAT0", "Charging\n")]);
        assert_eq!(read_power_state(dir.path()), PowerState::Ac);
        let dir = power_fixture(&[("BAT0", "Full\n")]);
        assert_eq!(read_power_state(dir.path()), PowerState::Ac);
        let empty = TempDir::new("power-empty").unwrap();
        assert_eq!(read_power_state(empty.path()), PowerState::Ac);
        let dir = power_fixture(&[("BAT0", "Not charging\n")]);
        assert_eq!(read_power_state(dir.path()), PowerState::Ac);
        let dir = power_fixture(&[("BAT0", "Unknown\n")]);
        assert_eq!(read_power_state(dir.path()), PowerState::Ac);
    }

    #[test]
    fn device_scope_battery_is_skipped() {
        let dir = TempDir::new("power-scope").unwrap();
        let supply = dir.path().join("BAT0");
        fs::create_dir_all(&supply).unwrap();
        fs::write(supply.join("status"), "Discharging\n").unwrap();
        fs::write(supply.join("type"), "Battery\n").unwrap();
        fs::write(supply.join("scope"), "Device\n").unwrap();
        assert_eq!(read_power_state(dir.path()), PowerState::Ac);
    }
}
