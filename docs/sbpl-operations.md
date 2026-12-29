# Sandbox operations

All 210 operations of the sandbox profile language (SBPL) on **macOS 27.3.1 (26C91), arm64**. Apple doesn't document
them, and other macOS versions differ.

## Evidence

| Word | Meaning |
|---|---|
| test | Denied or allowed in a small experiment, and the effect was seen |
| kernel | The check was read in Sandbox.kext, but not tried |
| code | The check was read in the program that makes it |
| program | The program contains the operation's name; how it uses it wasn't read |
| table | Only from the compiler's own table of operations |
| name | A guess from the name |

"Asked by" gives the kernel's MAC hook without the `mpo_` prefix, or the program that calls `sandbox_check`. The sandbox
only works for the second kind if that program asks. Hook names come from the public XNU header, which is slightly
older than this kernel.

## How rules are inherited

An operation without a rule uses the rule of its group: `file-read-data` → `file-read*` → `file*` → `default`. An exact
rule beats a group rule, wherever it stands. These groups aren't obvious from the names:

- `network-bind` belongs to `network-inbound`, so allowing inbound allows binding.
- `mach-task-name` → `mach-task-inspect` → `mach-task-read` → `mach-priv-task-port` → `mach-priv*`, not `mach-task*`.
- `file-mount-update` belongs to `file-mount`.
- `managed-preference-read` belongs to `user-preference-read`.
- `qtn-exec` and `qtn-exec-no-quarantine` belong to `qtn-user`.

Ten operations ignore `default`, so they need a rule of their own:

- Always **denied** otherwise: `file-write-setugid`, `job-creation`, `system-kas-info`, `storage-class-map`.
- Always **allowed** otherwise: `mach-derive-port`, `process-codesigning`, `system-privilege`, `exception-entitlement`,
  `process-exec-update-label`, `default-message-filter`.

## `(deny default)` doesn't deny everything

The compiler adds its own allow rules, depending on the version at the top of the profile. They come before the
profile's rules and are for exact operations and groups, so `(deny default)` doesn't close them. An explicit
`(deny …)` does.

- **Versions 1, 2 and 3:** `asr-parser-enter`, `coalition-info`, `consume-extension`, `file-graft`, `file-lock`,
  `file-ungraft`, `fs-info`, `isp-command-send`, `mach-task-exception-port-set`, `mach-task-special-port*`,
  `process-info-sandbox-container`, `process-iopolicy*`, `sandbox-check`, `syscall-mig`
- **1 and 2 only:** `necp-client-open`, `system-memorystatus-control`, `system-necp-client-action`
- **1 only:** `darwin-notification-post`, `dynamic-code-generation`, `file-clone`, `file-link`, `file-map-executable`,
  `file-test-existence`, `fs-quota*`, `fs-snapshot-mount`, `iokit-get-properties`, `iokit-open-service`, `mach-bootstrap`,
  `mach-cross-domain-lookup`, `nvram*`, `process-info*`, `socket-ioctl`, `socket-option-get`, `socket-option-set`,
  `syscall-unix`, `syscall-mach`, `system-fcntl`, `system-mac-syscall`

With `(version 1)(deny default)`, 67 of the 210 operations are still allowed, including the ones above that ignore
`default`. For example, the program can read details of every process. Versions 2 and 3 need rules for system calls before
anything runs. The compiler adds some: allowing `file-link` also allows the system calls `link` and `linkat`.

It also always allows a few things a process does to itself, such as signals and its own task port.

## Filters

`extension`, `process-attribute`, `require-entitlement`, `signing-identifier`, `system-attribute`, `uid` and similar
filters about the process or the Mac work with every operation. The tables list the others. For files, the path filters
(`literal`, `subpath`, `regex`, …), `file-mode`, `vnode-type`, `device-major`, `device-minor` and `filesystem-name` always
work, so only extra ones are listed.

## General

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 0 | `default` | Fallback for every operation without a rule of its own | the compiler |  | test |

## Files

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 13 | `file*` | All file operations except `file-write-setugid` | – |  | table |
| 14 | `file-chroot` | `chroot` | `vnode_check_chroot` |  | kernel |
| 15 | `file-clone` | Cloning a file (`clonefile`). Also needs `file-read-data` on the source and `file-write-create` on the copy | `vnode_check_clone` |  | test |
| 16 | `file-graft` | Grafting a disk image's file system onto a folder (APFS) | `graft_check_graft` |  | kernel |
| 17 | `file-ioctl` | `ioctl` on files and devices, terminals included | `vnode_check_ioctl` | `ioctl-command` | test |
| 18 | `file-issue-extension` | Making a token that gives another process access to a file or folder | the Sandbox policy's own system call | `extension-class`, `extension-flag` | kernel |
| 19 | `file-link` | Making a hard link. Also needs `file-write-create` | `vnode_check_link` |  | test |
| 20 | `file-lock` | `flock` and `fcntl` locks | `file_check_lock` |  | test |
| 21 | `file-map-executable` | Mapping a file as code, such as a library or plug-in. The shared cache of system libraries is exempt | `file_check_mmap` |  | kernel |
| 22 | `file-mknod` | Creating a device node; `file-write-create` is asked as well | `vnode_check_create` |  | kernel |
| 23 | `file-mount` | Mounting a file system. `diskarbitrationd` and other mount helpers ask it for their callers too | `mount_check_mount` |  | kernel |
| 24 | `file-mount-update` | Changing an existing mount (`mount -u`) | `mount_check_remount` | `mount-flag` | kernel |
| 25 | `file-read*` | All ways of reading. Asked by itself for `exchangedata` | `vnode_check_exchangedata` |  | test |
| 26 | `file-read-data` | Contents of files and lists of folders. Asked by `open`, `access`, `clonefile` and `copyfile` | `vnode_check_open`, `_access`, `_clone`, `_copyfile` |  | test |
| 27 | `file-read-metadata` | `stat`, `readlink`, `getattrlist` and listing the names of extended attributes | `vnode_check_stat`, `_getattrlist`, `_listextattr` |  | test |
| 28 | `file-read-xattr` | Reading an extended attribute | `vnode_check_getextattr` | `xattr` | kernel |
| 29 | `file-revoke` | `revoke` | `vnode_check_revoke` |  | kernel |
| 30 | `file-search` | The `searchfs` system call. Denying it didn't change what `mdfind` returns | `vnode_check_searchfs` |  | kernel |
| 31 | `file-test-existence` | Finding out whether a path exists, before anything else about it. Denied everywhere, programs can't even start | `vnode_check_lookup_preflight`, `_fsgetpath` | `path-lookup-properties` | test |
| 32 | `file-ungraft` | Undoing `file-graft` | `graft_check_ungraft` |  | kernel |
| 33 | `file-unmount` | Unmounting | `mount_check_umount` |  | kernel |
| 34 | `file-write*` | All ways of writing except `file-write-setugid`. Asked by itself for `exchangedata` and for `setattrlist` changes that have no operation of their own | `vnode_check_setattrlist`, `_exchangedata` |  | test |
| 35 | `file-write-acl` | Changing an access control list | `vnode_check_setacl` |  | kernel |
| 36 | `file-write-create` | Making a file, folder, link or clone, and the new name in a rename | `vnode_check_create`, `_rename`, `_link`, `_clone`, `_swap`, `_copyfile` |  | test |
| 37 | `file-write-data` | Contents: opening for writing, `truncate` | `vnode_check_open`, `_truncate`, `_access` |  | test |
| 38 | `file-write-finderinfo` | Finder information set through `setattrlist` | `vnode_check_setattrlist` |  | kernel |
| 39 | `file-write-flags` | `chflags` | `vnode_check_setflags` |  | kernel |
| 40 | `file-write-mode` | `chmod` | `vnode_check_setmode` |  | test |
| 41 | `file-write-owner` | `chown` | `vnode_check_setowner` |  | kernel |
| 42 | `file-write-setugid` | Changing the set-user-ID or set-group-ID bit, after `file-write-mode`. **Denied even with `(allow default)`**, and quietly: `chmod u+s` reports success but the bit stays off | `vnode_check_setmode` |  | test |
| 43 | `file-write-times` | `utimes` | `vnode_check_setutimes` |  | kernel |
| 44 | `file-write-unlink` | Deleting, and both names in a rename | `vnode_check_unlink`, `_rename`, `_swap` |  | kernel |
| 45 | `file-write-xattr` | Setting or removing an extended attribute | `vnode_check_setextattr`, `_deleteextattr` | `xattr` | kernel |

## File systems

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 46 | `fs-info` | `statfs`, and a volume's UUID or device number through `getattrlist` | `mount_check_stat`, `vnode_check_getattrlist` | `filesystem-name` | test |
| 47 | `fs-quota*` | All quota operations | – | `filesystem-name` | table |
| 48 | `fs-quota-get` | `quotactl`: reading limits and usage | `mount_check_quotactl` | `filesystem-name` | kernel |
| 49 | `fs-quota-on` | `quotactl`: turning quotas on | `mount_check_quotactl` | `filesystem-name` | kernel |
| 50 | `fs-quota-off` | `quotactl`: turning quotas off | `mount_check_quotactl` | `filesystem-name` | kernel |
| 51 | `fs-quota-set*` | Both operations that change quotas | – | `filesystem-name` | table |
| 52 | `fs-quota-set-limits` | `quotactl`: changing limits | `mount_check_quotactl` | `filesystem-name` | kernel |
| 53 | `fs-quota-set-usage` | `quotactl`: changing recorded usage | `mount_check_quotactl` | `filesystem-name` | kernel |
| 54 | `fs-quota-stat` | `quotactl`: asking whether quotas are on | `mount_check_quotactl` | `filesystem-name` | kernel |
| 55 | `fs-quota-sync` | `quotactl`: writing quota data to disk | `mount_check_quotactl` | `filesystem-name` | kernel |
| 56 | `fs-rename` | Renaming a volume through `setattrlist`. Not about renaming files | `vnode_check_setattrlist` |  | kernel |
| 57 | `fs-snapshot*` | All snapshot operations | – | path filters, `filesystem-name`, `snapshot-name` | table |
| 58 | `fs-snapshot-create` | Making an APFS snapshot | `mount_check_snapshot_create` | path filters, `filesystem-name`, `snapshot-name` | kernel |
| 59 | `fs-snapshot-delete` | Deleting one | `mount_check_snapshot_delete` | path filters, `filesystem-name`, `snapshot-name` | kernel |
| 60 | `fs-snapshot-mount` | Mounting one | `mount_check_snapshot_mount` | path filters, `filesystem-name`, `snapshot-name` | kernel |
| 61 | `fs-snapshot-revert` | Going back to one | `mount_check_snapshot_revert` | path filters, `filesystem-name`, `snapshot-name` | kernel |

## Mach and services

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 92 | `mach*` | All Mach operations except `mach-derive-port` | – |  | table |
| 93 | `mach-bootstrap` | Messages to launchd itself, over the bootstrap port. Only useful with a message filter | the Mach message filter |  | kernel |
| 94 | `mach-cross-domain-lookup` | By its name, looking up a service in another launchd domain. Nothing that asks it was found | not found | `global-name, local-name, xpc-service-name` | name |
| 95 | `mach-derive-port` | Making a connection port out of a service port. Allowed unless a rule denies it | the Mach message filter | `global-name, local-name, xpc-service-name`, `mach-derived-port-role` | kernel |
| 96 | `mach-host*` | Both host port operations. macOS denies them to normal processes anyway | – |  | table |
| 97 | `mach-host-exception-port-set` | Setting the exception ports for the whole Mac | `proc_check_set_host_exception_port` |  | kernel |
| 98 | `mach-host-special-port-set` | Setting a special port for the whole Mac | `proc_check_set_host_special_port` | `host-special-port` | kernel |
| 99 | `mach-issue-extension` | Making a token for looking up a service | the Sandbox policy's own system call | `global-name, local-name, xpc-service-name`, `extension-class` | kernel |
| 100 | `mach-lookup` | Reaching a service by name: most of what an app uses from macOS. The kernel asks again for services with a message filter | `launchd` | `global-name, local-name, xpc-service-name` | test |
| 101 | `mach-priv*` | Both privileged port operations | – |  | table |
| 102 | `mach-priv-host-port` | Getting the privileged host port | `system_check_host_priv` |  | kernel |
| 103 | `mach-priv-task-port` | Getting another process's task port with full control | `proc_check_get_task_with_flavor`, `_expose_task_with_flavor` | `target, target-signing-identifier` | kernel |
| 104 | `mach-register` | Offering a service under a name | `launchd` | `global-name, local-name, xpc-service-name` | code |
| 105 | `mach-task*` | Exception ports and special ports of tasks. Task ports are under `mach-priv-task-port` | – | `target, target-signing-identifier` | table |
| 106 | `mach-task-exception-port-set` | Setting who receives a task's crashes and exceptions | `proc_check_set_task_exception_port` | `target, target-signing-identifier`, `mach-exception-type/behavior` | kernel |
| 107 | `mach-task-inspect` | Getting a task port that can only look at basic details | `proc_check_get_task_with_flavor` | `target, target-signing-identifier` | kernel |
| 108 | `mach-task-name` | Getting a task port that only identifies the process | `proc_check_get_task_with_flavor` | `target, target-signing-identifier` | kernel |
| 109 | `mach-task-read` | Getting a task port that can read memory | `proc_check_get_task_with_flavor` | `target, target-signing-identifier` | kernel |
| 110 | `mach-task-special-port*` | Reading and setting a task's special ports | – | `target, target-signing-identifier`, `task-special-port` | table |
| 111 | `mach-task-special-port-get` | Reading one | `proc_check_get_task_special_port` | `target, target-signing-identifier`, `task-special-port` | kernel |
| 112 | `mach-task-special-port-set` | Setting one, such as the bootstrap port | `proc_check_set_task_special_port` | `target, target-signing-identifier`, `task-special-port` | kernel |

## IPC

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 71 | `ipc*` | All POSIX and System V operations | – |  | table |
| 72 | `ipc-posix*` | POSIX semaphores and shared memory | – | `ipc-posix-name` | table |
| 73 | `ipc-posix-sem*` | All POSIX semaphore operations | – | `ipc-posix-name`, `semaphore-owner` | table |
| 74 | `ipc-posix-sem-create` | `sem_open` that makes a new semaphore | `posixsem_check_create` | `ipc-posix-name`, `semaphore-owner` | kernel |
| 75 | `ipc-posix-sem-open` | `sem_open` of an existing one | `posixsem_check_open` | `ipc-posix-name`, `semaphore-owner` | kernel |
| 76 | `ipc-posix-sem-post` | `sem_post` | `posixsem_check_post` | `ipc-posix-name`, `semaphore-owner` | kernel |
| 77 | `ipc-posix-sem-unlink` | `sem_unlink` | `posixsem_check_unlink` | `ipc-posix-name`, `semaphore-owner` | kernel |
| 78 | `ipc-posix-sem-wait` | `sem_wait` | `posixsem_check_wait` | `ipc-posix-name`, `semaphore-owner` | kernel |
| 79 | `ipc-posix-shm*` | All POSIX shared memory operations | – | `ipc-posix-name` | table |
| 80 | `ipc-posix-shm-read-data` | `shm_open` for reading | `posixshm_check_open` | `ipc-posix-name` | kernel |
| 81 | `ipc-posix-shm-write*` | All ways of changing it | – | `ipc-posix-name` | table |
| 82 | `ipc-posix-shm-write-create` | `shm_open` that makes a new object | `posixshm_check_create` | `ipc-posix-name` | kernel |
| 83 | `ipc-posix-shm-write-data` | `shm_open` for writing | `posixshm_check_open` | `ipc-posix-name` | kernel |
| 84 | `ipc-posix-shm-write-unlink` | `shm_unlink` | `posixshm_check_unlink` | `ipc-posix-name` | kernel |
| 85 | `ipc-sysv*` | All System V operations | – |  | table |
| 86 | `ipc-sysv-msg` | Message queues (`msgget`, `msgsnd`, …) | `sysvmsq_check_*` |  | kernel |
| 87 | `ipc-sysv-sem` | Semaphores (`semget`, `semop`, …) | `sysvsem_check_*` |  | kernel |
| 88 | `ipc-sysv-shm` | Shared memory (`shmget`, `shmat`, …) | `sysvshm_check_*` |  | kernel |

## Network and sockets

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 113 | `necp-client-open` | Opening a handle to NECP, the kernel's network policy engine | `necp_check_open` |  | kernel |
| 114 | `network*` | All traffic | – | `socket-domain/type/protocol`, `local, remote, control-name`, path filters, `file-mode`, `vnode-type`, `filesystem-name` | test |
| 115 | `network-inbound` | Listening and receiving. launchd asks it for sockets it opens for a job | `socket_check_listen`, `_receive` | `socket-domain/type/protocol`, `local, remote, control-name`, path filters, `file-mode`, `vnode-type`, `filesystem-name` | kernel |
| 116 | `network-bind` | Binding to an address or socket file | `socket_check_bind`, `vnode_check_uipc_bind`, `skywalk_flow_check_listen` | `socket-domain/type/protocol`, `local, remote, control-name`, path filters, `file-mode`, `vnode-type`, `filesystem-name` | kernel |
| 117 | `network-outbound` | Connecting and sending, to addresses and to socket files | `socket_check_connect`, `_send`, `vnode_check_uipc_connect`, `skywalk_flow_check_connect` | `socket-domain/type/protocol`, `local, remote, control-name`, path filters, `file-mode`, `vnode-type`, `filesystem-name` | test |
| 159 | `socket-ioctl` | `ioctl` on a socket | `socket_check_ioctl` | `socket-domain/type/protocol`, `ioctl-command` | kernel |
| 160 | `socket-option*` | Reading and setting socket options | – | `socket-domain/type/protocol`, `socket-option-level/name` | table |
| 161 | `socket-option-get` | `getsockopt` | `socket_check_getsockopt` | `socket-domain/type/protocol`, `socket-option-level/name` | kernel |
| 162 | `socket-option-set` | `setsockopt` | `socket_check_setsockopt` | `socket-domain/type/protocol`, `socket-option-level/name` | kernel |

## Processes and code signing

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 5 | `coalition-info` | Asking about a coalition, the group of processes that macOS accounts for together | an unnamed hook (slot `reserved61` in the public header) | `coalition-info-flavor` | kernel |
| 12 | `dynamic-code-generation` | Mapping memory with `MAP_JIT`. Denied: `mmap` fails with `EINVAL`. Memory without `MAP_JIT` isn't covered | `proc_check_map_anon` |  | test |
| 123 | `process*` | Starting programs, `process-info*`, `process-iopolicy*` and `process-legacy-codesigning*` | – |  | table |
| 124 | `process-codesigning` | Every `csops` call, on top of the operations below. Allowed unless a rule denies it | `proc_check_get_cs_info`, `_set_cs_info` | `target, target-signing-identifier`, `codesigning-operation` | test |
| 125 | `process-exec*` | Running a program | `vnode_check_exec`, `_access` | path filters, `file-mode`, `filesystem-name` | test |
| 126 | `process-exec-interpreter` | Running a script through its `#!` line. `sh script` isn't covered | `vnode_check_exec` | path filters, `file-mode`, `filesystem-name` | test |
| 127 | `process-fork` | `fork` | `proc_check_fork` |  | test |
| 128 | `process-info*` | All ways of looking at processes | – |  | table |
| 129 | `process-info-codesignature` | Reading a process's signature. Only matters when the `process-legacy-codesigning` operation is denied as well: either one is enough | `proc_check_get_cs_info` | `target, target-signing-identifier` | test |
| 130 | `process-info-dirtycontrol` | Another process's "dirty" state, which tells macOS whether it can be killed | `proc_check_proc_info` | `target, target-signing-identifier` | kernel |
| 131 | `process-info-ledger` | Resource ledgers, as shown by `footprint` | `proc_check_ledger` | `target, target-signing-identifier` | test |
| 132 | `process-info-listpids` | Listing processes through `libproc` | `proc_check_proc_info` |  | test |
| 133 | `process-info-pidinfo` | Details of a process: name, path, times. Also asked for some `sysctl` process queries | `proc_check_proc_info`, `system_check_sysctlbyname` | `target, target-signing-identifier` | test |
| 134 | `process-info-pidfdinfo` | A process's open files | `proc_check_proc_info` | `target, target-signing-identifier` | kernel |
| 135 | `process-info-pidfileportinfo` | Its files held as Mach ports | `proc_check_proc_info` | `target, target-signing-identifier` | kernel |
| 136 | `process-info-rusage` | Its CPU, disk and energy use | `proc_check_proc_info` | `target, target-signing-identifier` | kernel |
| 137 | `process-info-sandbox-container` | The path of another process's app container | the Sandbox policy's own system call | `target, target-signing-identifier` | kernel |
| 138 | `process-info-setcontrol` | Setting process details, such as a thread's name | `proc_check_proc_info` | `target, target-signing-identifier` | kernel |
| 139 | `process-iopolicy*` | Reading and changing disk priority and related policies | – | `iopolicy-type/scope` | test |
| 140 | `process-iopolicy-get` | Reading them | `proc_check_iopolicysys` | `iopolicy-type/scope` | kernel |
| 141 | `process-iopolicy-set` | Changing them | `proc_check_iopolicysys` | `iopolicy-type/scope`, `iopolicy-policy` | kernel |
| 142 | `process-legacy-codesigning*` | All single `csops` queries. The older names without `legacy` still work | – | `target, target-signing-identifier` | test |
| 143 | `process-legacy-codesigning-blob-get` | The whole signature | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 144 | `process-legacy-codesigning-cdhash-get` | The code directory hash | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 145 | `process-legacy-codesigning-entitlements-blob-get` | Entitlements as XML | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 146 | `process-legacy-codesigning-entitlements-der-blob-get` | Entitlements as DER | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 147 | `process-legacy-codesigning-identity-get` | The signing identifier | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 148 | `process-legacy-codesigning-status*` | Reading and changing the status flags | – | `target, target-signing-identifier` | table |
| 149 | `process-legacy-codesigning-status-get` | Reading them | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 150 | `process-legacy-codesigning-status-set` | Changing them. If it is denied, `process-codesigning` decides | `proc_check_set_cs_info` | `target, target-signing-identifier` | kernel |
| 151 | `process-legacy-codesigning-teamid-get` | The team identifier | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 152 | `process-legacy-codesigning-text-offset-get` | Where the running slice starts in the file | `proc_check_get_cs_info` | `target, target-signing-identifier` | kernel |
| 153 | `pseudo-tty` | Terminal pairs. Denied, `grantpt` still works, but the process isn't given its `/dev/ttys…` device automatically | `pty_notify_grant`, `_close` |  | kernel |
| 158 | `signal` | Sending a signal to another process | `proc_check_signal` | `target, target-signing-identifier`, `signal-number` | test |

## Devices, IOKit and NVRAM

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 4 | `boot-arg-set` | Each boot argument when the NVRAM variable `boot-args` is written. macOS denies it to normal processes anyway | `iokit_check_set_properties` | `boot-arg` | kernel |
| 7 | `device*` | Both device operations | – |  | table |
| 8 | `device-camera` | Camera use | CoreMediaIO, `tccd`, WebKit |  | program |
| 9 | `device-microphone` | Microphone use | CoreAudio, `tccd`, WebKit |  | program |
| 63 | `hid-control` | Controlling keyboard, mouse and other input at a low level: a hook for it, and one `ioctl` command. SkyLight asks too | `iokit_check_hid_control`, `vnode_check_ioctl` |  | kernel |
| 64 | `iokit*` | All IOKit operations | – |  | table |
| 65 | `iokit-get-properties` | Reading a driver's properties, by name. Denied, `ioreg` lists far fewer (5 lines instead of 34 for the Mac's own entry). NVRAM is `nvram-get` | `iokit_check_get_property` | `iokit-property`, `iokit-registry-entry-class, iokit-connection, iokit-usb-interface-class` | test |
| 66 | `iokit-issue-extension` | Making a token for opening a driver | the Sandbox policy's own system call | `extension-class` | kernel |
| 67 | `iokit-open*` | Both ways of opening a driver | – |  | table |
| 68 | `iokit-open-user-client` | Opening a driver connection of a certain class. Takes a filter for the calls made through it | `iokit_check_open` | `iokit-registry-entry-class, iokit-connection, iokit-usb-interface-class` | kernel |
| 69 | `iokit-open-service` | Opening a service, asked with the driver's own class | `iokit_check_open_service` | `iokit-registry-entry-class, iokit-connection, iokit-usb-interface-class`, `iokit-user-client-type` | kernel |
| 70 | `iokit-set-properties` | Setting a driver's properties | `iokit_check_set_properties` | `iokit-property`, `iokit-registry-entry-class, iokit-connection, iokit-usb-interface-class` | kernel |
| 89 | `isp-command-send` | Sending commands to the image signal processor, the camera hardware. The camera daemons ask too | `mac_iokit_check_send_isp_command` | `isp-command` | kernel |
| 118 | `nvram*` | All NVRAM operations | – | `nvram-variable` | table |
| 119 | `nvram-delete` | Deleting a variable | `iokit_check_set_properties` | `nvram-variable` | kernel |
| 120 | `nvram-get` | Reading a variable. Denied, `nvram -p` shows nothing | `iokit_check_get_property` | `nvram-variable` | test |
| 121 | `nvram-set` | Writing a variable | `iokit_check_set_properties` | `nvram-variable` | kernel |

## Preferences, notifications and app services

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 1 | `appleevent-send` | Sending Apple events to another app | `appleeventsd` | `appleevent-destination` | program |
| 2 | `asr-parser-enter` | Entering a named "ASR parser" sandbox state; what a parser is here wasn't found out | `libsystem_sandbox` | `asr-parser-domain`, `asr-parser-name` | program |
| 3 | `authorization-right-obtain` | Getting a right from Authorization Services (`system.preferences` and so on) | `authd` | `right-name` | program |
| 6 | `consume-extension` | Using a sandbox extension token that another process issued | the Sandbox policy's own system call | `extension-class`, `extension-token-type/attribute` | kernel |
| 10 | `darwin-notification-post` | Posting a Darwin notification (`notify_post`) | `notifyd` | `notification-name, notification-payload` | program |
| 11 | `distributed-notification-post` | Posting a distributed notification to other apps | `distnoted`, CoreFoundation | `notification-name, notification-payload` | program |
| 62 | `generic-issue-extension` | Making a token of a class that isn't about a file, service or driver | the Sandbox policy's own system call | `extension-class` | kernel |
| 90 | `job-creation` | Creating and controlling launchd jobs. **Denied even with `(allow default)`**; needs a rule that names it | `launchd`, `smd` |  | code |
| 91 | `lsopen` | Opening apps and documents through Launch Services (`open`). What it opens runs outside the sandbox | LaunchServices, FrontBoard |  | test |
| 122 | `opendirectory-user-modify` | Changing a local user record. macOS denies it to normal processes anyway | OpenDirectory's `PlistFile` module |  | program |
| 197 | `user-preference*` | Reading and writing preferences | – | `preference-domain` | table |
| 198 | `user-preference-read` | Reading an app's preferences, by domain. A file rule that allows the `.plist` is enough by itself | CoreFoundation (`cfprefsd`) | `preference-domain` | test |
| 199 | `managed-preference-read` | By its name, reading preferences set by an organisation | not found | `preference-domain` | name |
| 200 | `user-preference-write` | Changing them | CoreFoundation (`cfprefsd`) | `preference-domain` | program |

## System

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 157 | `sandbox-check` | Asking what another process's sandbox allows | the Sandbox policy's own system call | most filters, for the thing asked about | kernel |
| 167 | `sysctl*` | Reading and writing `sysctl` values | – | `sysctl-name` | table |
| 168 | `sysctl-read` | Reading a value, by name | `system_check_sysctlbyname` | `sysctl-name` | test |
| 169 | `sysctl-write` | Changing a value | `system_check_sysctlbyname` | `sysctl-name` | kernel |
| 170 | `system*` | All system operations except `system-kas-info` and `system-privilege` | – |  | table |
| 171 | `system-acct` | Turning process accounting on or off (`acct`) | `system_check_acct` |  | kernel |
| 172 | `system-audit` | Audit settings and records | `system_check_audit`, `_auditctl`, `_auditon`, `proc_check_setaudit`, `_setauid` |  | kernel |
| 173 | `system-automount` | Setting off an automount by going to its folder | `vnode_check_trigger_resolve` | path filters | kernel |
| 174 | `system-debug` | Debugging another process (`ptrace`) | `proc_check_debug` | `target, target-signing-identifier` | kernel |
| 175 | `system-fcntl` | `fcntl` commands. Denied completely, programs abort while they start | `file_check_fcntl` | `fcntl-command` | test |
| 176 | `system-fsctl` | `fsctl` commands, special requests to a file system | `mount_check_fsctl` | `fsctl-command` | kernel |
| 177 | `system-info` | A few named facts. Apple's profiles only use `net.link.addr` and `vfs.disk-space` | `system_check_info` | `info-type` | kernel |
| 178 | `system-kas-info` | Where the kernel is in memory. macOS denies it to normal processes anyway | `system_check_kas_info` | `kas-info-selector` | kernel |
| 179 | `system-kext*` | All kernel extension operations | – |  | table |
| 180 | `system-kext-load` | Loading one | `kext_check_load` | `kext-bundle-id` | kernel |
| 181 | `system-kext-unload` | Unloading one | `kext_check_unload` | `kext-bundle-id` | kernel |
| 182 | `system-kext-query` | Listing them | `kext_check_query` |  | kernel |
| 183 | `system-mac*` | The two operations below | – |  | table |
| 184 | `system-mac-label` | Setting a MAC label on an open file | `file_check_set` |  | kernel |
| 185 | `system-mac-syscall` | Calling a kernel security policy directly, by policy name and number. The sandbox's own calls count too | `proc_check_syscall_mac` | `mac-policy-name, mac-syscall-number` | kernel |
| 186 | `system-memorystatus-control` | Memory pressure settings and the order in which processes are killed | `proc_check_memorystatus_control` | `memorystatus-control-command` | kernel |
| 187 | `system-necp-client-action` | Requests to NECP, the network policy engine | `necp_check_client_action` | `necp-client-action` | kernel |
| 188 | `system-nfssvc` | Running an NFS server. macOS denies it to normal processes anyway | `system_check_nfsd` |  | kernel |
| 189 | `system-package-check` | `fcntl(F_PATHPKG_CHECK)`: whether a path goes through a package. `system-fcntl` is asked afterwards | `file_check_fcntl` |  | test |
| 190 | `system-privilege` | Using a kernel privilege, by number. `(with grant)` can hand one out. Allowed unless a rule denies it | `priv_check`, `priv_grant` | `privilege-id` | kernel |
| 191 | `system-reboot` | Restarting or shutting down through the system call | `system_check_reboot` | `reboot-flags` | kernel |
| 192 | `system-sched` | Changing a process's priority (`nice`) | `proc_check_sched` | `target, target-signing-identifier` | test |
| 193 | `system-set-time` | Setting the clock | `system_check_settime` |  | kernel |
| 194 | `system-socket` | Making a socket, **except** ordinary ones: stream and datagram sockets for IPv4, IPv6 and socket files are never checked here. Use `network*` for those | `socket_check_create` | `socket-domain/type/protocol` | test |
| 195 | `system-suspend-resume` | Suspending or resuming another process | `proc_check_suspend_resume` |  | kernel |
| 196 | `system-swap` | Turning swap on or off | `system_check_swapon`, `_swapoff` |  | kernel |

## System calls

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 163 | `syscall*` | All three kinds of system call | – |  | table |
| 164 | `syscall-unix` | BSD system calls, by number. Works for single calls: `(deny syscall-unix (syscall-number SYS_statfs64))` | `proc_check_syscall_unix` | `syscall-number` | test |
| 165 | `syscall-mach` | Mach traps, by number. Denied, nothing runs | set up in `policy_init` | `machtrap-number` | test |
| 166 | `syscall-mig` | Messages to the kernel's own Mach routines, by name. Denied, nothing runs | set up in `policy_init` | `kernel-mig-routine` | test |

## Quarantine

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 154 | `qtn-exec` | Quarantine: setting the flags for a file that may be run | the Quarantine extension | path filters | name |
| 155 | `qtn-exec-no-quarantine` | The same, without quarantine. Denied by default | the Quarantine extension | path filters | name |
| 156 | `qtn-user` | Quarantine: marking a file as chosen by the user | the Quarantine extension | path filters | name |

## Rules inside other rules

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 204 | `default-message-filter` | What happens to calls and messages that no rule in the filter names | – |  | table |
| 205 | `iokit-async-external-method` | Asynchronous driver calls, by number | the driver filter | `iokit-method-number` | table |
| 206 | `iokit-external-method` | Driver calls, by number | the driver filter | `iokit-method-number` | table |
| 207 | `iokit-external-trap` | Driver traps, by number | the driver filter | `iokit-trap-number` | table |
| 208 | `mach-message-send` | Mach messages to the service, by number | the Mach message filter | `message-number, message-name`, `kernel-mig-routine` | kernel |
| 209 | `xpc-message-send` | XPC messages to the service, by name or number | not found | `message-number, message-name` | table |

## Not access checks

| No. | Operation | What it controls | Asked by | Own filters | Evidence |
|---|---|---|---|---|---|
| 201 | `exception-entitlement` | By its name, which sandbox exception entitlements count. No Apple profile text uses it | not found | `exception-entitlement-name/value` | name |
| 202 | `storage-class-map` | Not a permission: gives files a storage class with `(with assign-storage-class …)`. An ordinary profile can't use it | the kernel, for each file | path filters | kernel |
| 203 | `process-exec-update-label` | Not a permission: chooses the sandbox a new program gets, with `(with default-sandbox …)` | `cred_label_update_execve` | path filters | kernel |

## Names that aren't operations

The compiler's table continues after number 209 with modifiers, which go inside `(with …)`: `send-signal`, `report`,
`no-report`, `deprecated`, `sip-override`, `message`, `user-approval`, `no-approval-prompt`, `authority`, `telemetry`,
`telemetry-backtrace`, `errno`, `enable-state-flag`, `autobox-telemetry` and `restrictive-default`.

`(version 1)` still accepts some old names. `iokit-open` means `iokit-open-user-client`, `system-misc` means `system*`,
`time-set` means `system-set-time`, and `file-unlink` means `file-write-unlink`. Others do nothing at all:
`ipc-posix-issue-extension`, `ipc-posix-shm-read-metadata`, `load-unsigned-code`, `mach-kernel-endpoint`,
`mach-per-user-lookup`, `qtn-download` and `system-chud`.

## How this was worked out

1. Names, groups, filters and built-in rules come from tables and text in `libsandbox.1.dylib`. The groups match
   what `sandbox_check` answers for all 210 operations, once the built-in rules are taken into account.
2. In Sandbox.kext, every call to the function that evaluates a rule was traced back to the hook it belongs to.
3. The system's libraries and programs were searched for operation names, and launchd's checks were read.
4. Doubtful cases were tried with `sandbox-exec`, one denied operation at a time.
