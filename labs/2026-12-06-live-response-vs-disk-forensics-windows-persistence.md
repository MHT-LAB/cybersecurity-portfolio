# Live Response vs Disk Forensics: Finding Windows Persistence Two Ways and Preserving the Evidence

**Domain:** Incident Response / Digital Forensics
**Tools used:** LimaCharlie (free tier), Velociraptor, qemu-img, sha256sum / shasum, Sleuth Kit (mmls, fsstat, fls, icat, istat, mactime), reglookup, Autopsy 4, Kali Linux
**Type:** Self-directed hands-on lab on a Windows 11 VM and a Kali Linux analysis VM

## Scenario
I wanted to sharpen two skills I'll need in incident response: examining a disk properly, and preserving evidence so it holds up. So I staged a small incident on a Windows 11 VM, investigated it live, then investigated the same machine again from a hashed forensic image, and compared what each method caught. Everything is my own lab activity: one VM, no real attacker, no client data.

What I staged, within about one second: a small file in a public folder, a scheduled task that runs Notepad at logon, a per-user Run-key value that runs Notepad, and a second file that I created and deleted right away. Notepad is harmless, so the point was the traces, not the payload.

## Approach

**Phase 1: Setup**
1. Stopped an unused sensor on another machine so the LimaCharlie free tier stayed under its limit.
2. Created an installation key with a lab tag, limited to one sensor, and installed the sensor on the VM from a shared folder.
3. Ran three clock and time zone commands to record the VM's offset. It was UTC-5, which matters when comparing local and UTC timestamps later.

**Phase 2: Staging the activity**
1. Created the file, the scheduled task, and the Run-key value, then created and deleted the second file.

**Phase 3: Live response**
1. Pulled the sensor's autoruns list, network sockets and a folder listing. The task and file showed up. The Run key did not.
2. Ran process-event queries. Both persistence commands appeared, with the same parent process (one PowerShell session).
3. Used Velociraptor through LimaCharlie to collect scheduled tasks, startup items and PowerShell history. The startup-items artifact found the Run key.
4. Captured memory with Velociraptor and hashed the download on receipt.
5. Isolated the VM from the network, confirmed it, then rejoined it and confirmed the sensor came back.

**Phase 4: Imaging and chain of custody**
1. Shut the VM down. Windows applied pending updates at shutdown, so the image includes those changes.
2. Cloned the VM bundle with the original powered off, converted the disk chain to a raw image with `qemu-img`, and set it read-only.
3. Hashed the image with SHA-256, then re-verified the hash on the Kali analysis VM through a read-only shared folder.

**Phase 5: Disk analysis**
1. Read the partition table with `mmls` and the Windows volume with `fsstat`.
2. Created a case in Autopsy and ingested the image. Its integrity module's SHA-256 matched the earlier hashes.
3. Extracted the user's registry hive and the task file by address with `icat`, hashed each, and read the Run key with `reglookup` and the task XML with `iconv`.
4. Searched the deleted-entry listing, the NTFS change journal (`$UsnJrnl`) and the transaction log (`$LogFile`) for the deleted file.
5. Built a narrow timeline with `mactime` around the known time and compared it to the live data.

**Technique notes**
- Autopsy's Recent Activity module reported errors on Linux. It still produced some results (installed programs, shell bags, USB devices), but I could not rely on it for the Run key, so I read the registry hive directly with `reglookup`. Reading the source yourself is a better check than trusting a module's summary.
- When searching the change journal for a deleted file, use the full file name. A short keyword like `deleteme` matches hundreds of Windows update scratch files (`$$DeleteMe...`) and buries the real result.

## Findings

| Item | Live response | Disk analysis |
|---|---|---|
| Scheduled task | Seen in autoruns, process event and Velociraptor | Task file present: created 01:33:02 UTC, logon trigger, runs Notepad |
| Run key | **Missed by the autoruns snapshot.** Caught by a process event and Velociraptor startup items | Found in the registry hive. Key last-write 01:33:02 UTC. **Not visible in the file-system timeline** |
| Who ran it | Same parent process for both commands | Windows Prefetch shows `schtasks.exe` created for the first time one second after the file was made |
| Deleted file | No record | Not recoverable. Only a circumstantial sign: the parent folder's modified time moved |
| My own response | Reported by the tools | Task file access time and folder access times match my own collection and listing |

- **Each source missed something.** The autoruns snapshot missed the Run key. So did a file-system timeline, because Windows writes registry changes to the hive lazily. Only the registry key's own timestamp and the process events caught it.
- **The deleted file was gone.** I found no entry in the deleted listing, the change journal or `$LogFile`, not even for the file I had not deleted. Windows applied updates at shutdown, which reused file-table entries and rolled the journal past my timestamps. A negative result is still a result if I can explain why.
- **My own response leaves traces.** In a real case these get listed as responder activity so nobody reads them as an attacker.

**Chain of custody**

| Item | SHA-256 |
|---|---|
| Disk image (raw, 68,719,476,736 bytes), at creation, again on the analysis VM, and again in Autopsy | `5220aa248c397970d68ca615701d0d8eb3926e86f7dc4fb36476d662c1c01dd1` (all three matched) |
| Memory capture (zip), hash at receipt | `ffa2f89cb7347ddd7aa711a4559a9f9145aeba630aed7871eb0124a789187d23` |

Autopsy's own integrity check, run when the image was ingested, reported the same SHA-256:

![Autopsy Data Source Integrity result showing the MD5, SHA-1 and SHA-256 of the disk image](../assets/autopsy-integrity-hash.png)

"Hash at receipt" is deliberate. The platform gave me no source hash for the downloads, so the hash proves the file did not change after I received it, not that it matched what the endpoint produced.

**Limits.** I captured memory but did not analyze it in this lab. The PowerShell history file held only the first three commands, and I could not explain why, so I did not rely on it. This was one machine and a staged event with no attacker hiding anything, so I make no claim about how these methods perform against a real intrusion.

Workflow I'd document for a repeatable runbook: record time and time zone → triage live (use both autoruns and the per-user Run key artifact) → capture memory and hash on receipt → isolate only with the owner's approval → shut down, image, hash, set read-only → verify the hash after every move → analyze the copy only → extract single items by address with their own hashes → search with full names → list my own response traces → report.

## Takeaways
- Two data sources disagreed, and the disagreement was the finding.
- Hash at every hand-off and say exactly what the hash proves.
- Deleted-file evidence on a busy system expires quickly, which is the case for acting early.
- Next lab: a leaked AWS access key, investigated through CloudTrail.
