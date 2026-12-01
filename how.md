# Debugging MS Acc Reviver on Windows 8.1

Windows Settings can display the same connection error for failures in the sign-in page, the FireFive adapter, or Windows account APIs. Find the last successful step before changing anything.

```text
Settings sign-in page
  -> FireFive authentication
  -> Windows account handoff
  -> wlidsvc and fiv_adapter
  -> Windows OnlineId
  -> Calendar / LiveComm
```

Record HTTP statuses, HRESULTs, and trace checkpoints. For account identifiers, record lengths and format checks. Leave passwords, tickets, keys, and full response bodies out of traces.

## Settings says it cannot reach Microsoft

An HTTP 200 confirms that the sign-in page loaded. Check whether its JavaScript could run.

1. Inspect the rendered response for literal NUL bytes.
2. Extract its inline JavaScript and check that it parses with the Windows JScript engine. The original investigation checked both System32 and SysWOW64 copies of cscript.exe.
3. If the source passes Node's syntax check but the rendered script fails, check how the page template expands escape sequences.

The affected page contained two literal NUL bytes. The server evaluated the regex escape inside the page template, turning it into a literal NUL before JScript saw it. Escaping the backslash in the template preserved the intended regex escape in the rendered script.

## Password accepted, but Windows fails at Switch

Check that the Settings page requested FireFive profile permission before handing the account to Windows. If the handoff reaches the adapter, capture the FireFive ETW provider, `716487e1-6941-4dc7-a63b-76a0b2de5711`. Reproduce the failure and check the last completed stage. Successful request preparation and transport followed by `0x8007000D` during decoding points to response validation. Record the parser checkpoint and byte offset to identify the failing field.

In this case, the response carried a valid custom or empty last name. The parser accepted only the literal name `FireFive`. The fix accepts bounded printable display names, including an empty last name. See `src/adapter/fiv_response.c` on the adapters branch.

## Calendar fails after Windows sign-in

### Find the process and match its symbols

1. Start the FireFive ETW capture and check it with a synthetic adapter event. In the original trace, the test event arrived and Calendar produced no adapter events. That confirmed the collector worked and shifted the investigation to Windows app and broker events, then to the native startup calls.
2. Close and reopen Calendar to trigger another sign-in attempt. On the affected Windows 8.1 release, the Calendar client runs in `WWAHost.exe`. Select the PID whose launch command identifies Calendar and whose modules include `Microsoft.WindowsLive.Platform.dll`. Follow the client into the separate LiveComm process for `Microsoft.WindowsLive.Platform.Service.dll`. Recheck PIDs on each launch.
3. Identify the exact DLL build and architecture loaded by each process. Use the PDB identity from its PE debug record to load matching Microsoft symbols. The symbols name the functions and the disassembly identifies the calls and their next instructions. Record addresses as module-relative offsets (RVAs), then add the current load base when setting a breakpoint. Resolve the offsets again for any other DLL build.

### Attach and capture native return values

The original observers used the Windows debugging API and hardware execution breakpoints. They left the target instructions untouched. The observers used separate runs to trace the Calendar client, LiveComm, and the OnlineId call path.

1. Attach to the selected PID with `DebugActiveProcess` and set `DebugSetProcessKillOnExit(FALSE)`. In the `WaitForDebugEvent` loop, handle the initial attach breakpoint before arming the function breakpoints. If the DLL loads later, bind its breakpoints when the module-load event supplies the base address.
2. Save each target thread's debug registers before arming it. Apply the same setup to threads created during the trace. The observer stops if a thread already has hardware breakpoints in use.
3. At a breakpoint, use the instruction pointer to identify the site. At an instruction immediately after a native call that returns an HRESULT, record the low 32 bits of `RAX` (`EAX`) and the caller's module-relative offset. That gives the original HRESULT before a later layer wraps it in a generic error.
4. To trace `CStartupManager::DetermineDefaultAccount`, stop at its entry and keep the thread that hit it. Single-step inside that function. At each call instruction, temporarily move the breakpoint to the instruction immediately after the call and resume. This steps over the callee and records its return in order. When one call narrows the failure, trace that call more closely on the next launch.
5. Resume unrelated exceptions with normal exception handling. On completion, a stop request, or timeout, clear active stepping, restore the saved debug registers, and detach with `DebugActiveProcessStop`. In the observer logs, `ARMED` means the breakpoints were set and `RESTORED=1` confirms register restoration.

For example, the original x64 observer set the entry breakpoint at `Microsoft.WindowsLive.Platform.Service.dll+0xCCD08` for its matched DLL. It emitted `DEFAULT_ACCOUNT_BEGIN`, then one `CALL_RETURN` line per observed call with the call-site RVA and `EAX`. The return trace is what narrowed the failure from a generic Calendar error to a single native call.

### What the return trace showed

| Stage | Before the fix |
| --- | --- |
| Calendar platform client initialization | `0x80004005` |
| Remote-process activation factory | Succeeded |
| Factory's default-user call | `0x80004005` |
| LiveComm's `DetermineDefaultAccount` | `0x80004005` |

Tracing the default-account call narrowed it to this chain.

```text
CStartupManager::DetermineDefaultAccount
  -> OnlineIdAuthenticator::get_AuthenticatedSafeCustomerId
  -> CIDFromString
```

A probe at `CIDFromString` checked only the input length, whether it was hexadecimal, and whether it started with `firefive:`. The input was 61 characters, had the FireFive prefix, and failed the hex check. The same probe showed that the failure occurred during conversion. The existing bridge covered `UserIdentity::get_SafeCustomerId`. Calendar startup calls the separate authenticator getter.

A second probe at the OnlineId property lookup counted eight properties and logged presence flags for known names. `PUID`, `CID`, and `AuthMembername` were present. `PWID`, the property expected by the older path, was absent. The probe did not log the property values.

The authenticator bridge uses the 16-character hexadecimal PUID from the same authorized result. It checks that the original lookup succeeded, that the stored ID has the canonical FireFive format, and that the PUID is valid and nonzero. The stored CID and SID stay intact. See `src/onlineid/fiv_onlineid_cid_bridge.c` on the adapters branch.

After the fix, the ID conversion, default-account lookup, and platform initialization returned `S_OK`, and Calendar opened on x64. That check covered startup. Calendar synchronization and live x86 startup were outside its scope.

## Installer sign-in window never appears

Check the process exit code and verify that the signed-in desktop user can read the files needed to launch the prompt. If those files are readable, check the launcher and its handoff. One earlier failure returned `0x000006F7`. The fix shortened the bootstrap command and sent the loader through a protected pipe.

If the installer instead reports **Could not read the backup records**, inspect the backup directory's permissions. The installer expects an Administrators/SYSTEM-protected directory. Extra user access can fail the trust check even when the backup files are intact.

## Other checks

| Symptom | What to check |
| --- | --- |
| A fresh one-hour token is rejected | Compare the issuer and client clocks. The decoder allows up to 120 seconds of client clock skew at issuance and still rejects expired tokens. |
| The account service reports `0x80048883` after a configuration edit | Compare the installed configuration with the version-matched signed original. The installer recognizes a specific older edit and restores the corresponding signed file. |
| A reinstall spends a long time in backup | Check whether the installed files already match the expected payload. Version 0.4.0 verifies current files before taking another recovery snapshot. New backups are hashed during the copy and verified afterward. |

Installer fixtures exercise install, revert, and recovery with mocked service control. A live Windows 8.1 check is needed to verify sign-in end to end.
