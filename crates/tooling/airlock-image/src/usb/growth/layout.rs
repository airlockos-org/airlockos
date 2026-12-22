//! Pure GPT checks shared by the pre-mutation and post-expansion observations.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub(crate) struct Partition {
    // Kernel partition path; order and numbering must match the seed.
    pub(crate) node: String,
    // First 512-byte sector, preserved throughout expansion.
    pub(crate) start: u64,
    // Number of 512-byte sectors occupied by this partition.
    pub(crate) size: u64,
    // GPT role GUID, distinguishing the ESP from the Linux root.
    #[serde(rename = "type")]
    kind: String,
    // Stable partition UUID, required before any layout mutation.
    uuid: String,
    // Preserve every additional sfdisk field when comparing identities.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Table {
    // Only GPT has the backup-header semantics used here.
    label: String,
    // Whole-disk path reported by sfdisk, checked against the selected USB.
    device: String,
    // Logical sector size; Airlock seed images require 512 bytes.
    sectorsize: u64,
    // Disk UUID, which must survive header relocation.
    id: String,
    // Last usable sector following the secondary GPT header relocation.
    pub(crate) lastlba: u64,
    // Exactly two entries: ESP followed by root.
    pub(crate) partitions: Vec<Partition>,
    // Keep unmodeled diagnostic fields in recovery records.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

pub(crate) fn checked_layout(
    table: &Table,
    target: &Path,
    partition: &Path,
    disk_bytes: u64,
) -> Result<()> {
    ensure!(table.label == "gpt", "Root expansion requires GPT.");
    ensure!(table.sectorsize == 512, "Expected 512-byte image sectors.");
    ensure!(
        Path::new(&table.device) == target,
        "Partition table device mismatch."
    );
    ensure!(
        table.partitions.len() == 2,
        "Expected exactly ESP and root; refusing a custom layout."
    );

    let (esp, root) = (&table.partitions[0], &table.partitions[1]);
    ensure!(
        esp.node == format!("{}1", target.display()) && Path::new(&root.node) == partition,
        "Unexpected partition numbering/order."
    );
    ensure!(
        esp.kind
            .eq_ignore_ascii_case("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
            && root
                .kind
                .eq_ignore_ascii_case("0FC63DAF-8483-4772-8E79-3D69D8477DE4"),
        "Expected EFI system partition followed by Linux root."
    );

    let esp_end = esp
        .start
        .checked_add(esp.size)
        .context("ESP sector overflow")?;
    let root_end = root
        .start
        .checked_add(root.size)
        .context("root sector overflow")?;
    ensure!(
        esp.start >= 34
            && esp.size > 0
            && esp_end <= root.start
            && root.size > 0
            && root_end <= table.lastlba.saturating_add(1)
            && table.lastlba <= (disk_bytes / 512).saturating_sub(34),
        "Invalid or overlapping partition boundaries."
    );
    ensure!(
        !root.uuid.is_empty() && !esp.uuid.is_empty() && !table.id.is_empty(),
        "Missing partition identities."
    );
    Ok(())
}

pub(crate) fn checked_result(before: &Table, after: &Table, disk_bytes: u64) -> Result<()> {
    ensure!(before.id == after.id, "Disk UUID changed during expansion.");
    ensure!(
        before.partitions.len() == 2 && after.partitions.len() == 2,
        "Unexpected partition count after expansion"
    );
    ensure!(
        before.partitions[0] == after.partitions[0],
        "ESP changed during expansion."
    );

    let mut expected = before.partitions[1].clone();
    let new = &after.partitions[1];
    ensure!(
        new.size >= expected.size,
        "Refusing to shrink the root partition."
    );
    expected.size = new.size;
    ensure!(
        &expected == new,
        "Root start/identity changed; refusing filesystem resize."
    );
    ensure!(
        fills_disk(after, disk_bytes),
        "Root partition or GPT header did not expand to the end of the disk."
    );
    Ok(())
}

pub(crate) fn fills_disk(table: &Table, bytes: u64) -> bool {
    table.partitions.get(1).is_some_and(|root| {
        (bytes / 512)
            .checked_sub(1)
            .and_then(|last| last.checked_sub(table.lastlba))
            .is_some_and(|free| free < 2048)
            && table
                .lastlba
                .checked_add(1)
                .and_then(|v| v.checked_sub(root.start))
                .and_then(|v| v.checked_sub(root.size))
                .is_some_and(|free| free < 2048)
    })
}
