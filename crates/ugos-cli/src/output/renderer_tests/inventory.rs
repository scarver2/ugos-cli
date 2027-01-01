use super::*;
use serde_json::json;
use ugos_client::types::{kvm, system};

const GIB: i64 = 1 << 30;

#[test]
fn vm_detail_appends_disks_images_then_interfaces() -> Result<()> {
    let vm = serde_json::from_value(json!({
        "virtualMachineName":"vm-7", "virtualMachineDisplayName":"builder",
        "systemType":"Linux", "systemVersion":"6", "storageName":"pool",
        "core":{"value":4}, "memory":{"value":2_097_152},
        "device":{"usbController":0,"usbDevices":[],"graphicsCard":"vga","bootType":"efi"},
        "otherConfig":{"autoMaticStartUp":true,"keyboardLanguage":"en","shareDirectory":[]},
        "dists":[{"bus":"virtio","size":4_194_304,"dev":"vda","order":1}],
        "images":[{"path":"/iso/os.iso","dev":"sr0","order":2}],
        "networks":[{"name":"lab","type":"bridge","macAddress":"02:00:00:00:00:01"}]
    }))?;
    assert_rows(
        &vm_detail_rows(&vm),
        &[
            ["Name", "builder"],
            ["UUID", "vm-7"],
            ["OS", "Linux 6"],
            ["CPUs", "4"],
            ["Memory", "2048 MiB"],
            ["Storage", "pool"],
            ["Boot", "efi"],
            ["Graphics", "vga"],
            ["Auto-start", "true"],
            ["Disk vda", "4096 MiB (virtio)"],
            ["ISO sr0", "/iso/os.iso"],
            ["NIC lab", "bridge 02:00:00:00:00:01"],
        ],
    );
    Ok(())
}

#[test]
fn overview_counts_running_guests_and_keeps_host_units_separate() -> Result<()> {
    let ov: kvm::Overview = serde_json::from_value(json!({
        "hostStats":{"cpuUtil":12.34,"totalUsedMem":3*GIB,"hostTotalMem":8*GIB,"vmUsedMem":GIB},
        "vmList":[{"virName":"a","virDisplayName":"idle","status":"stopped"},
            {"virName":"b","virDisplayName":"build","status":"running","guestCpuPercent":17,
             "guestUsedMemory":1_048_576,"systemType":"Linux"}]
    }))?;
    assert_rows(
        &overview_rows(&ov),
        &[
            ["Host CPU", "12.3%"],
            ["Host memory", "3.0 GiB of 8.0 GiB used"],
            ["Memory by VMs", "1.0 GiB"],
            ["VMs", "2 total, 1 running"],
            ["  idle", "stopped, 0% CPU, 0 MiB"],
            ["  build", "running, 17% CPU, 1024 MiB"],
        ],
    );
    assert_rows(
        &[VmRow::from(&ov.vm_list[1])],
        &[["build", "running", "17%", "1024 MiB", "Linux"]],
    );
    assert_rows(
        &host_info_rows(&HostInfo {
            cores: 8,
            memory: 8 * GIB,
        }),
        &[["CPU Cores", "8"], ["Memory", "8.0 GiB"]],
    );
    Ok(())
}

#[test]
fn storage_groups_guest_usage_under_its_volume() -> Result<()> {
    let usage: Vec<kvm::StorageUsage> = serde_json::from_value(json!([
        {"name":"pool","usedCapacity":GIB,"usedPercent":6.25,"availableCapacity":12*GIB,
         "totalCapacity":16*GIB,"vmUsages":[{"virDisplayName":"build","usedCapacity":GIB,"usedPercent":6.25}]},
        {"name":"empty","availableCapacity":GIB,"totalCapacity":GIB}
    ]))?;
    assert_rows(
        &storage_usage_rows(&usage),
        &[
            [
                "pool",
                "1.0 GiB used by KVM (6.2%), 12.0 GiB free of 16.0 GiB",
            ],
            ["  build", "1.0 GiB (6.25%)"],
            [
                "empty",
                "0.0 GiB used by KVM (0.0%), 1.0 GiB free of 1.0 GiB",
            ],
        ],
    );
    Ok(())
}

#[test]
fn network_detail_distinguishes_mapping_from_subnet() {
    let net = NetworkDetail {
        network_name: "lab".into(),
        network_uuid: "net-1".into(),
        network_type: "bridge".into(),
        network_mode: "auto".into(),
        mapping_network: "eth1".into(),
        enable_ipv4: true,
        ipv4_subnet: "192.0.2.0/24".into(),
        ..Default::default()
    };
    assert_rows(
        &net_detail_rows(&net),
        &[
            ["Name", "lab"],
            ["UUID", "net-1"],
            ["Type", "bridge"],
            ["Mode", "auto"],
            ["Interface", "eth1"],
            ["IPv4", "true"],
            ["IPv4 Subnet", "192.0.2.0/24"],
            ["IPv6", "false"],
        ],
    );
}

#[test]
fn machine_inventory_marks_beta_and_ecc_only_when_present() {
    let mut machine = system::MachineInfo {
        common: system::MachineCommon {
            nas_name: "lab".into(),
            model: "X".into(),
            product_series: "Mini".into(),
            serial: "test-1".into(),
            system_version: "2".into(),
            last_turn_on_time: "Monday".into(),
            run_time: 3661,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut expected = vec![
        ["Name", "lab"],
        ["Model", "X (Mini)"],
        ["Serial", "test-1"],
        ["UGOS", "2"],
        ["Booted", "Monday (up 1h 1m)"],
    ];
    assert_rows(&machine_info_rows(&machine), &expected);
    machine.common.beta = true;
    machine.common.run_time += 86400;
    machine.hardware.cpu.push(system::CpuInfo {
        model: "chip".into(),
        core: 4,
        thread: 8,
        temperature: 42,
        ..Default::default()
    });
    for is_ecc in [true, false] {
        machine.hardware.mem.push(system::MemInfo {
            size: 4 * GIB,
            mhz: "3200 MHz".into(),
            manufacturer: "lab".into(),
            model: "DIMM".into(),
            is_ecc,
        });
    }
    machine.hardware.net.push(system::NetInfo {
        model: "eth0".into(),
        ip: "192.0.2.1".into(),
        mac: "02:00:00:00:00:01".into(),
        speed: 2500,
        ..Default::default()
    });
    expected[3][1] = "2 (beta)";
    expected[4][1] = "Monday (up 1d 1h 1m)";
    expected.extend([
        ["CPU", "chip — 4 cores / 8 threads, 42 °C"],
        ["Memory", "4.0 GiB 3200 MHz (lab, DIMM, ECC)"],
        ["Memory", "4.0 GiB 3200 MHz (lab, DIMM)"],
        ["Net eth0", "192.0.2.1 / 02:00:00:00:00:01 — 2500 Mbit/s"],
    ]);
    assert_rows(&machine_info_rows(&machine), &expected);
}
