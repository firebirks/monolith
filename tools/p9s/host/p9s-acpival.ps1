#Requires -Version 7.0
# P9-S restricted single-VM ACPI validation (library; dot-sourced by
# coordinator-lib.ps1). Purpose: one supervised check that the native
# VirtualBox ACPI power button shuts one laboratory VM down: the Debian VM
# (P9S-D12, validated live on 2026-11-21) or the Ubuntu VM (P9S-U24). The
# paging values cannot be calibrated before such checks exist, and normal
# test actions need approved paging values: this capability breaks that
# circle for exactly one VM per session, one start and one ACPI request,
# and for nothing else. It is not a test mode and grants no exception to
# the normal gate:
#   - the targets are a closed table (Get-P9SAcpiValidationTargets), each
#     bound to its role in the local configuration; a session is bound to
#     the one target its authorization names and keeps it; its actions are
#     the acpi.* entries of the coordinator, none accepts a VM name, text,
#     keys, a plan or a command; the only dispatches are one vm.start and
#     one vm.acpi of that target;
#   - it needs an owner-written authorization file naming that purpose,
#     that VM, the permitted actions, one start, one ACPI request, a window
#     of at most 4 hours, its own memory minimum and the boundaries below;
#     P9S-U24 needs schema version 2 (memory in MiB by name, target code in
#     the id); the file is checked, not trusted as a cryptographic proof:
#     the same Windows account can write it. It is the only way in: without
#     a valid file acpi.open is refused, and without a validation session
#     opened with one, whose ledger entry names the same target and file,
#     every later live step is refused, before the coordinator lock, any
#     VirtualBox query or any dispatch (Get-P9SAcpiUnauthorized; dry runs
#     included); acpi.preflight reads no VM state without a valid file;
#   - no VirtualBox VM process of any VM may run on the host when the
#     session opens and when the start is dispatched (Windows process list,
#     not VirtualBox: another project's VM is never touched, only waited
#     for);
#   - the monitor must be a Monitor-mode run with the paging stop required
#     (so it reports UNCALIBRATED while the paging values are unapproved),
#     fresh, alive, the 300-second commit qualification met, commit below
#     90 %, no WARNING, UNKNOWN, STOP or ABORT, measurements complete, and,
#     before the start and during the observation, at least the memory
#     minimum of the authorization (MiB, as the Windows counter reports
#     it; never below the target's floor in the table, which refuses lower
#     values and approves nothing).
#     The coordinator calls that ACPI_VALIDATION_ELIGIBLE; it is not READY
#     and the monitor state is not changed;
#   - the budgets (one start, one ACPI request) live in
#     acpi-validation-ledger.json next to the coordinator files, keyed by
#     the authorization id, and are spent before the dispatch: a restart,
#     a crash or a lost session record cannot give them back, and an
#     authorization id opens one session only. A ledger that cannot be
#     read, is absent after use, or is older than its revision record is
#     never an empty one: every validation step and every emergency ACPI
#     request is refused (SHUTDOWN_HISTORY_UNCERTAIN), the file is kept as
#     it is, and only read-only observation remains. The emergency path
#     records its requests in the same ledger (version 2), before its stop
#     request and its dispatch: one ACPI request per VM is counted across
#     both paths, and the stop request is only an auxiliary record of it;
#   - success is a power-off observed after the request, never the request
#     itself; a VM that stays on, an unreadable state or a VirtualBox
#     failure leaves ACPI_VALIDATION_UNRESOLVED, which blocks every new
#     validation and test session until acpi.confirm-off observes the VM
#     off. No second request, no keyboard input, no forced power-off.

function Get-P9SAcpiValidationCapability {
    [pscustomobject]@{ name = 'ACPI_VALIDATION'; live_enabled = $true; note = 'live only inside a validation session opened with a valid owner authorization; without one every live step is refused before any VirtualBox query' }
}
# The only VMs a validation can target, each bound to its role in the local
# configuration (vms.debian, vms.ubuntu), to the authorization schemas that
# may name it and to the lowest memory minimum an authorization may set
# for it. Nothing else is a target: not a name from a request, not another
# configured VM, not another project's VM.
function Get-P9SAcpiValidationTargets {
    [ordered]@{
        'P9S-D12' = [pscustomobject]@{ vm = 'P9S-D12'; role = 'debian'; index = 0; code = 'd12'; schemas = @('p9s-acpi-validation-authorization/1', 'p9s-acpi-validation-authorization/2'); min_available_mib_floor = 8192 }
        'P9S-U24' = [pscustomobject]@{ vm = 'P9S-U24'; role = 'ubuntu'; index = 1; code = 'u24'; schemas = @('p9s-acpi-validation-authorization/2'); min_available_mib_floor = 8192 }
    }
}
# The target entry of a VM name: only an exact name of the table that the
# local configuration gives the same role; otherwise $null.
function Get-P9SAcpiValidationTarget([AllowNull()][AllowEmptyString()][string]$Vm) {
    $t = Get-P9SAcpiValidationTargets
    if (-not $Vm -or $Vm -cnotin @($t.Keys)) { return $null }
    $e = $t[$Vm]; $names = @(Get-P9SVmNames)
    if ($names.Count -le $e.index -or [string]$names[$e.index] -cne $Vm) { return $null }
    $e
}
function Get-P9SAcpiAuthorizationSchemas { 'p9s-acpi-validation-authorization/1', 'p9s-acpi-validation-authorization/2' }
# Every field an authorization may hold: a misspelled, duplicated or extra
# field (a second target, another limit) is refused, never ignored.
function Get-P9SAcpiAuthorizationFields {
    'schema', 'note', 'authorization_id', 'purpose', 'target_vm', 'permitted_actions', 'max_startups', 'max_acpi_requests', 'valid_from_utc', 'expires_utc',
    'monitor_conditions', 'preflight_checks', 'supervision', 'on_stop_or_abort', 'provisional_safeguard_approved', 'approved_by', 'approved_utc'
}
# The memory field: version 1 (P9S-D12 only) says mb and means MiB, as the
# Windows counter; version 2 names the unit.
function Get-P9SAcpiMemoryField([string]$Schema) { if ($Schema -ceq 'p9s-acpi-validation-authorization/1') { 'provisional_min_available_mb' } else { 'provisional_min_available_mib' } }
# Property names that occur twice in one JSON object (a parser keeps only
# the last, so a second target_vm would win unseen).
function Get-P9SJsonDuplicateNames([string]$Text) {
    $out = [System.Collections.Generic.List[string]]::new()
    $doc = $null
    try { $doc = [System.Text.Json.JsonDocument]::Parse($Text) } catch { return @() }
    try {
        $walk = $null
        $walk = {
            param($el, [string]$path)
            if ($el.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
                $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                foreach ($p in $el.EnumerateObject()) { if (-not $seen.Add($p.Name)) { $out.Add("$path$($p.Name)") }; & $walk $p.Value "$path$($p.Name)." }
            } elseif ($el.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) { foreach ($i in $el.EnumerateArray()) { & $walk $i $path } }
        }
        & $walk $doc.RootElement ''
    } finally { $doc.Dispose() }
    @($out)
}
function Get-P9SAcpiValidationActions { 'acpi.preflight', 'acpi.open', 'acpi.start', 'acpi.observe', 'acpi.shutdown', 'acpi.confirm-off', 'acpi.integrity', 'acpi.finalize' }
# the actions an authorization must list to be usable (the others are
# read-only or close the session)
function Get-P9SAcpiAuthorizedActions { 'acpi.open', 'acpi.start', 'acpi.observe', 'acpi.shutdown', 'acpi.integrity' }
function Get-P9SAcpiValidationLimits {
    [pscustomobject]@{
        max_startups = 1; max_acpi_requests = 1; max_window_hours = 4; provisional_min_available_mib = 8192
        shutdown_wait_s = 180; max_wait_s = 600; authorization_max_bytes = 16384
    }
}
function Get-P9SAcpiMonitorConditions { [ordered]@{ mode = 'Monitor'; paging_stop = 'Required'; commit_gate_s = 300; commit_below_pct = 90 } }
function Get-P9SAcpiPreflightChecks { 'monitor-eligible', 'virtualbox-not-quarantined', 'target-observed-off', 'no-unresolved-validation', 'config-reference-present' }
function Get-P9SAcpiStopPolicy { 'halt-then-emergency-acpi-shutdown-no-repeat' }
# phases in which no VM of the validation can be running unseen
function Get-P9SAcpiResolvedPhases { 'OPEN', 'START_FAILED', 'OFF_CONFIRMED', 'OFF_AFTER_DEADLINE', 'OFF_REQUEST_UNCONFIRMED', 'OFF_WITHOUT_ACPI', 'OFF_ABNORMAL' }
function Test-P9SAcpiEntryResolved($E) { [bool]($E -and [string]$E.phase -cin (Get-P9SAcpiResolvedPhases)) }

# ------------------------------------------------------------ authorization
function ConvertTo-P9SAuthTime($v) {
    if ($v -is [datetime]) { if ($v.Kind -eq [DateTimeKind]::Utc) { return $v } elseif ($v.Kind -eq [DateTimeKind]::Local) { return $v.ToUniversalTime() } else { return $null } }
    if ($v -is [string] -and $v -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$') {
        $d = [datetime]::MinValue
        if ([datetime]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    }
    $null
}
# Checks one authorization file. Never trusted beyond its fields: it is a
# plain file the operator's account can write.
function Read-P9SAcpiAuthorization {
    param([Parameter(Mandatory)][string]$Path, [string]$KitDir)
    $reasons = [System.Collections.Generic.List[string]]::new()
    $out = { [pscustomobject]@{ ok = ($reasons.Count -eq 0); reasons = @($reasons); auth = $auth; sha256 = $sha; id = $(if ($auth) { $auth.authorization_id } else { $null }) } }
    $auth = $null; $sha = $null
    $lim = Get-P9SAcpiValidationLimits
    $full = $null; try { $full = [IO.Path]::GetFullPath($Path) } catch {}
    if (-not $full -or -not (Test-Path -LiteralPath $full -PathType Leaf)) { $reasons.Add('AUTHORIZATION_MISSING'); return (& $out) }
    if ($KitDir -and $full.StartsWith(([IO.Path]::GetFullPath($KitDir).TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) { $reasons.Add('AUTHORIZATION_IN_TOOLKIT'); return (& $out) }
    $fi = Get-Item -LiteralPath $full
    if ($fi.Length -gt $lim.authorization_max_bytes) { $reasons.Add('AUTHORIZATION_TOO_LARGE'); return (& $out) }
    $sha = Get-FileSha256 $full
    $o = $null; $text = $null
    try { $text = Get-Content -LiteralPath $full -Raw; $o = $text | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { $reasons.Add('AUTHORIZATION_INVALID_JSON'); return (& $out) }
    $schema = if ($o -is [System.Collections.IDictionary]) { [string]$o['schema'] } else { $null }
    if ($schema -cnotin @(Get-P9SAcpiAuthorizationSchemas)) { $reasons.Add('AUTHORIZATION_SCHEMA_UNSUPPORTED'); return (& $out) }
    $v2 = $schema -ceq 'p9s-acpi-validation-authorization/2'
    foreach ($k in @(Get-P9SJsonDuplicateNames $text)) { $reasons.Add("AUTHORIZATION_DUPLICATE_FIELD:$k") }
    foreach ($k in @($o.Keys)) { if ([string]$k -cnotin @(Get-P9SAcpiAuthorizationFields)) { $reasons.Add("AUTHORIZATION_UNKNOWN_FIELD:$k") } }
    # exactly one target, a string naming an entry of the table that this
    # schema may name and that the configuration gives the same role
    $tv = $o['target_vm']
    $tg = if ($tv -is [string]) { Get-P9SAcpiValidationTarget $tv } else { $null }
    $target = if ($tg) { $tg.vm } else { $null }
    if (-not $tg -or $schema -cnotin @($tg.schemas)) { $reasons.Add('AUTHORIZATION_TARGET_NOT_ALLOWED') }
    # version 2 ids carry the target code, so that an id cannot be moved to
    # the other VM by editing the target alone
    $id = [string]$o['authorization_id']
    $idm = [regex]::Match($id, $(if ($v2) { '^acpiauth-(d12|u24)-[0-9]{8}-[0-9a-f]{8}$' } else { '^acpiauth-[0-9]{8}-[0-9a-f]{8}$' }))
    if (-not $idm.Success) { $reasons.Add('AUTHORIZATION_ID_INVALID') }
    elseif ($v2 -and $tg -and $idm.Groups[1].Value -cne $tg.code) { $reasons.Add('AUTHORIZATION_ID_TARGET_MISMATCH') }
    if ([string]$o['purpose'] -cne 'ACPI_VALIDATION') { $reasons.Add('AUTHORIZATION_PURPOSE') }
    $acts = @($o.permitted_actions)
    if (-not $acts.Count -or @($acts | Where-Object { $_ -isnot [string] -or $_ -cnotin (Get-P9SAuthorizedActionsList) }).Count -or @($acts | Group-Object | Where-Object Count -gt 1).Count -or $acts -cnotcontains 'acpi.open') { $reasons.Add('AUTHORIZATION_ACTIONS_INVALID') }
    foreach ($k in 'max_startups', 'max_acpi_requests') { if ($o[$k] -isnot [long] -and $o[$k] -isnot [int] -or [long]$o[$k] -ne 1) { $reasons.Add("AUTHORIZATION_BUDGET:$k") } }
    $from = ConvertTo-P9SAuthTime $o.valid_from_utc; $to = ConvertTo-P9SAuthTime $o.expires_utc
    if (-not $from -or -not $to) { $reasons.Add('AUTHORIZATION_TIME_INVALID') }
    elseif ($to -le $from) { $reasons.Add('AUTHORIZATION_TIME_INVALID') }
    elseif (($to - $from).TotalHours -gt $lim.max_window_hours) { $reasons.Add('AUTHORIZATION_WINDOW_TOO_LONG') }
    # the monitor conditions of this version, and the session's own memory
    # minimum under the unit name of the schema, never below the target's
    # floor (a refusal threshold, not an approval)
    $mc = $o['monitor_conditions']; $want = Get-P9SAcpiMonitorConditions; $memKey = Get-P9SAcpiMemoryField $schema
    $mcOk = $mc -is [System.Collections.IDictionary]
    if ($mcOk) {
        foreach ($k in $want.Keys) { if ([string]$mc[$k] -cne [string]$want[$k]) { $mcOk = $false } }
        foreach ($k in @($mc.Keys)) { if ([string]$k -cnotin (@($want.Keys) + $memKey)) { $mcOk = $false; if ($v2 -and [string]$k -ceq 'provisional_min_available_mb') { $reasons.Add('AUTHORIZATION_MEMORY_UNIT') } } }
    }
    $minMb = if ($mcOk) { $mc[$memKey] } else { $null }
    $floor = if ($tg) { [long]$tg.min_available_mib_floor } else { [long]$lim.provisional_min_available_mib }
    if (-not $mcOk -or ($minMb -isnot [long] -and $minMb -isnot [int]) -or [long]$minMb -lt $floor) { $reasons.Add('AUTHORIZATION_MONITOR_CONDITIONS') }
    $pf = @($o.preflight_checks)
    if (@(Compare-Object -ReferenceObject @(Get-P9SAcpiPreflightChecks) -DifferenceObject @($pf | ForEach-Object { [string]$_ }) -CaseSensitive).Count) { $reasons.Add('AUTHORIZATION_PREFLIGHT_CHECKS') }
    if ([string]$o.supervision -cne 'operator-present') { $reasons.Add('AUTHORIZATION_SUPERVISION') }
    if ([string]$o.on_stop_or_abort -cne (Get-P9SAcpiStopPolicy)) { $reasons.Add('AUTHORIZATION_STOP_POLICY') }
    if ($o.provisional_safeguard_approved -isnot [bool] -or -not $o.provisional_safeguard_approved) { $reasons.Add('AUTHORIZATION_SAFEGUARD_NOT_APPROVED') }
    if ([string]::IsNullOrWhiteSpace([string]$o.approved_by) -or [string]$o.approved_by -match '^<.*>$' -or -not (ConvertTo-P9SAuthTime $o.approved_utc)) { $reasons.Add('AUTHORIZATION_APPROVAL_INCOMPLETE') }
    if ($reasons.Count -eq 0) {
        $auth = [ordered]@{
            authorization_id = $id; authorization_sha256 = $sha; schema = $schema; target_vm = $target; permitted_actions = @($acts)
            max_startups = 1; max_acpi_requests = 1; valid_from_utc = $from.ToString('o'); expires_utc = $to.ToString('o')
            min_available_mib = [long]$minMb; approved_utc = (ConvertTo-P9SAuthTime $o.approved_utc).ToString('o')
        }
    }
    & $out
}
function Get-P9SAuthorizedActionsList { @(Get-P9SAcpiAuthorizedActions) }
# The time window, checked at every use against the stored copy (editing
# the file later changes nothing), and the installation rule.
function Test-P9SAcpiAuthorizationTime($Auth, [datetime]$Now, $Ctx) {
    $from = ConvertTo-P9SAuthTime $Auth.valid_from_utc; $to = ConvertTo-P9SAuthTime $Auth.expires_utc
    if (-not $from -or -not $to) { return 'AUTHORIZATION_TIME_INVALID' }
    $w = Get-P9SAcpiInstallationReason $Auth $from $Ctx
    if ($w) { return $w }
    if ($Now -lt $from) { return 'AUTHORIZATION_NOT_YET_VALID' }
    if ($Now -ge $to) { return 'AUTHORIZATION_EXPIRED' }
    $null
}

# Once an installation of the persistent state exists (state.init,
# p9s-state-init.ps1), an authorization is usable only when its approval
# (approved_utc) and the start of its window (valid_from_utc) are both
# later than the installation's initialized_utc: a new installation voids
# every permit issued, or valid, before it, so that a permit spent in a
# history that was lost or replaced is never spent again. The times are
# compared as instants in UTC at the precision they are written with (a
# time without a fraction is the start of its second); equal is not later.
# No installation (no anchor and nothing under the state root): nothing to
# void. An installation whose state cannot be established (an unreadable
# anchor, an initialization in progress, a folder without its anchor, an
# access error) refuses. A context without the Installation member (the
# test contexts) has no installation.
function Get-P9SAcpiInstallationReason($Auth, [datetime]$From, $Ctx) {
    $f = Get-Prop $Ctx 'Installation'
    if (-not $f) { return $null }
    $i = $null
    try { $i = & $f } catch { $i = $null }
    if (-not $i -or -not $i.known) { return 'AUTHORIZATION_INSTALLATION_UNKNOWN' }
    if (-not $i.installed) { return $null }
    if ($i.initialized_utc -isnot [datetime]) { return 'AUTHORIZATION_INSTALLATION_UNKNOWN' }
    $ap = ConvertTo-P9SAuthTime $Auth.approved_utc
    if (-not $ap -or $From -le $i.initialized_utc -or $ap -le $i.initialized_utc) { return 'AUTHORIZATION_BEFORE_INSTALLATION' }
    $null
}

# ------------------------------------------------------------ monitor
# ACPI_VALIDATION_ELIGIBLE: the structural and freshness checks of the
# normal reader with every reason kept except the uncalibrated status,
# plus Monitor mode with the paging stop required, D: confirmed, no storage
# event, complete measurements and, before the start, the provisional
# memory minimum. -ForShutdown (the one ACPI request) also tolerates a
# WARNING, UNKNOWN or broken qualification: the request lowers the load;
# STOP, ABORT, a stale or dead monitor still refuse (the emergency path
# stays available for them).
function Test-P9SAcpiValidationState {
    param([AllowNull()][AllowEmptyString()][string]$Text, [long]$NowQpc, [long]$QpcFrequency, [scriptblock]$IsMonitorAlive, [double]$MinAvailableMb = 0, [switch]$ForShutdown)
    $t = Test-SafetyState -Text $Text -NowQpc $NowQpc -QpcFrequency $QpcFrequency -PagingStop NotRequired -IsMonitorAlive $IsMonitorAlive
    $tolerated = if ($ForShutdown) { @('STATUS_UNCALIBRATED', 'STATUS_WARNING', 'STATUS_QUALIFYING', 'STATUS_UNKNOWN', 'GATE_INCOMPLETE', 'COMMIT_INVALID', 'SAMPLING_GAP') } else { @('STATUS_UNCALIBRATED') }
    $bad = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $t.reasons) { if ($r -cnotin $tolerated) { $bad.Add($r) } }
    $doc = $null; try { $doc = $Text | ConvertFrom-Json -ErrorAction Stop } catch {}
    $commit = $null; $avail = $null; $cal = $null
    if ($doc -is [pscustomobject] -and $doc.schema -eq 'p9s-hostmon-state/1') {
        if ([string]$doc.monitor.mode -cne 'Monitor') { $bad.Add('ACPI_VALIDATION_REQUIRES_MONITOR_MODE') }
        if ([string]$doc.monitor.paging_stop -cne 'Required') { $bad.Add('ACPI_VALIDATION_REQUIRES_PAGING_STOP_REQUIRED') }
        if (-not $ForShutdown) {
            if ($doc.external_disk -and ($doc.external_disk.present -ne $true -or $doc.external_disk.identity_ok -ne $true)) { $bad.Add('EXTERNAL_DISK_NOT_CONFIRMED') }
            if ($doc.storage_events -and [int]$doc.storage_events.count_since_start -gt 0) { $bad.Add('STORAGE_EVENTS') }
            if (($doc.paging -and $doc.paging.inputs_complete -ne $true) -or -not $doc.memory -or -not (Test-Finite $doc.memory.avail_mb)) { $bad.Add('MEASUREMENTS_INCOMPLETE') }
        }
        $commit = $doc.commit.pct; $cal = if ($doc.paging) { [string]$doc.paging.calibration } else { $null }
        if ($doc.memory) { $avail = $doc.memory.avail_mb }
        if ($MinAvailableMb -gt 0 -and (-not (Test-Finite $avail) -or [double]$avail -lt $MinAvailableMb)) { $bad.Add('MEMORY_BELOW_PROVISIONAL_MINIMUM') }
    }
    [pscustomobject]@{ ok = ($bad.Count -eq 0); state = $(if ($bad.Count) { 'ACPI_VALIDATION_NOT_ELIGIBLE' } else { 'ACPI_VALIDATION_ELIGIBLE' }); reasons = @($bad)
        status = $t.status; run_id = $t.run_id; commit_pct = $commit; avail_mb = $avail; paging_calibration = $cal }
}

# ------------------------------------------------------------ ledger
# The ledger is the only record of the budgets. What the toolkit cannot
# establish from it is refused, never taken for an unused budget:
#   - absent: an empty ledger only where none was ever used (no revision
#     record, no validation session record); absent after use is
#     ACPI_LEDGER_MISSING;
#   - unreadable (locked, empty, truncated, not JSON, a duplicated name,
#     another schema, an entry without its id, a duplicated id, a budget
#     count that is not a whole number >= 0, a malformed list of emergency
#     requests or a malformed or impossible emergency request, see below):
#     ACPI_LEDGER_UNREADABLE;
#   - older than its revision record (a restored copy): ACPI_LEDGER_STALE;
#     the same revision with other content, or an unreadable revision
#     record: ACPI_LEDGER_INCONSISTENT.
# Each save raises the revision by one, reads the file back, then writes
# the revision record (acpi-validation-ledger.revision.json: the revision
# and the SHA-256 of the text). Nothing is repaired, reset or recreated on
# read: the files stay as they are for the operator. A ledger written
# before the record existed (no revision, no record) is read as it is
# until its next save. This guards against accidents (a failed or partial
# write, a deleted file, a restored backup), not against someone who edits
# both files under the same Windows account.
# Version 2 is version 1 plus "emergency", the list of the ACPI requests of
# the emergency path that no validation entry counts. Version 1 is read as
# it is; every save writes version 2 and keeps the entries as they are.
# emergency.acpi-shutdown records its request there, under the coordinator
# lock and before the stop request and the dispatch: id, target VM, session,
# time, phase (REQUESTING until the dispatch returns, REQUESTED, then
# OFF_OBSERVED, ABORTED_OBSERVED or UNRESOLVED), events. A request stays
# open, and spends the one request of its VM, until a session.close that
# observes the VM off or aborted closes it (closed_utc, closed_by); a closed
# request stays in the list as history. A request without a well-formed id,
# a VM name, a known phase or a valid time, two requests of one id, two open
# requests of one VM, a request closed by halves, or a version 1 ledger with
# the list make the ledger unreadable: an impossible history is not an
# unused budget. The toolkit of ccf9b64 reads a ledger that holds any
# emergency request as unreadable, earlier versions any version 2 ledger.
function Get-P9SAcpiLedgerSchemas { 'p9s-acpi-validation-ledger/1', 'p9s-acpi-validation-ledger/2' }
function Get-P9SAcpiEmergencyPhases { 'REQUESTING', 'REQUESTED', 'OFF_OBSERVED', 'ABORTED_OBSERVED', 'UNRESOLVED' }
# What is wrong with one emergency request of a version 2 ledger, or $null.
function Test-P9SAcpiEmergencyRequest($Q) {
    if ($Q -isnot [System.Collections.IDictionary] -or $Q.id -isnot [string] -or -not $Q.id) { return 'emergency request without its id' }
    if ($Q.id -cnotmatch '^emergency-\d{8}T\d{9}Z-[0-9a-f]{8}$') { return 'emergency request id' }
    if ($Q.target_vm -isnot [string] -or -not $Q.target_vm) { return 'emergency request without its VM' }
    if ($Q.target_vm -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { return 'emergency request VM name' }
    if ($null -ne $Q.session_id -and ($Q.session_id -isnot [string] -or -not $Q.session_id)) { return 'emergency request session' }
    if (-not (ConvertTo-P9SAuthTime $Q.requested_utc)) { return 'emergency request time' }
    if ($Q.phase -isnot [string] -or $Q.phase -cnotin (Get-P9SAcpiEmergencyPhases)) { return 'emergency request phase' }
    if ($Q.events -isnot [System.Collections.IList]) { return 'emergency request events' }
    $closed = $null -ne $Q.closed_utc
    if ($closed -ne ($null -ne $Q.closed_by)) { return 'emergency request closed by halves' }
    if ($closed -and (-not (ConvertTo-P9SAuthTime $Q.closed_utc) -or [string]$Q.closed_by -cne 'session.close')) { return 'emergency request close' }
    $null
}
function New-P9SAcpiLedger { [ordered]@{ schema = 'p9s-acpi-validation-ledger/2'; revision = 0; entries = @(); emergency = @() } }
function Get-P9SAcpiLedgerRevisionPath($Ctx) { $p = Get-Prop $Ctx 'LedgerPath'; if ($p) { [IO.Path]::ChangeExtension([string]$p, '.revision.json') } else { $null } }
function Get-P9STextSha256([string]$Text) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.UTF8Encoding]::new($false).GetBytes($Text))).ToLowerInvariant() }
function Test-P9SAcpiCount($v) { ($v -is [int] -or $v -is [long]) -and $v -ge 0 }
# The structure every ledger must have: $null, or what is wrong with it.
function Test-P9SAcpiLedgerDoc($D) {
    if ($D -isnot [System.Collections.IDictionary] -or [string]$D.schema -cnotin (Get-P9SAcpiLedgerSchemas) -or $null -eq $D.entries) { return 'schema' }
    if ([string]$D.schema -ceq 'p9s-acpi-validation-ledger/2') {
        if (-not $D.Contains('emergency') -or $D.emergency -isnot [System.Collections.IList]) { return 'emergency list' }
        $qids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $qvms = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($q in @($D.emergency)) {
            $bad = Test-P9SAcpiEmergencyRequest $q
            if ($bad) { return $bad }
            if (-not $qids.Add($q.id)) { return 'duplicated emergency id' }
            if ($null -eq $q.closed_utc -and -not $qvms.Add($q.target_vm)) { return 'two open emergency requests for one VM' }
        }
    } elseif ($D.Contains('emergency')) { return 'emergency list in version 1' }
    if ($D.Contains('revision') -and -not (Test-P9SAcpiCount $D.revision)) { return 'revision' }
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($e in @($D.entries)) {
        if ($e -isnot [System.Collections.IDictionary] -or -not $e.authorization_id) { return 'entry' }
        if (-not (Test-P9SAcpiCount $e.startups_used) -or -not (Test-P9SAcpiCount $e.acpi_used)) { return 'budget count' }
        if (-not $ids.Add([string]$e.authorization_id)) { return 'duplicated id' }
    }
    $null
}
function Read-P9SAcpiLedgerRevision($Ctx) {
    $r = Read-StateFile -Path (Get-P9SAcpiLedgerRevisionPath $Ctx)
    $bad = [pscustomobject]@{ present = $true; ok = $false; revision = $null; sha256 = $null }
    if (-not $r.ok) { $bad.present = ($r.error -ne 'missing'); return $bad }
    $d = $null; try { $d = $r.text | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch {}
    if ($d -isnot [System.Collections.IDictionary] -or [string]$d.schema -cne 'p9s-acpi-validation-ledger-revision/1' -or -not (Test-P9SAcpiCount $d.revision) -or [string]$d.sha256 -cnotmatch '^[0-9a-f]{64}$') { return $bad }
    [pscustomobject]@{ present = $true; ok = $true; revision = [long]$d.revision; sha256 = [string]$d.sha256 }
}
# Why an absent ledger was in use ($null: never used): its revision record
# exists, or the session record is, or cannot be shown not to be, the
# record of a validation session.
function Get-P9SAcpiLedgerUse($Ctx, $Rev) {
    if ($Rev.present) { return 'its revision record exists' }
    $sr = Read-P9SSession $Ctx
    if (-not $sr.ok) { return 'the session record is unreadable' }
    if ($sr.session -and [string]$sr.session.kind -ceq 'AcpiValidation') { return 'a validation session record names it' }
    # a stop request that names the ledger revision recording its request
    if (Get-Prop $Ctx 'StopRequestPath') {
        $sq = Read-P9SStopRequestState $Ctx
        if ($sq.ok -and $null -ne $sq.doc.ledger_revision) { return "the stop request records ledger revision $($sq.doc.ledger_revision)" }
    }
    $null
}
function Read-P9SAcpiLedger($Ctx) {
    $p = Get-Prop $Ctx 'LedgerPath'
    $no = { param([string]$Why, [string]$Detail) [pscustomobject]@{ ok = $false; reason = $Why; doc = $null; detail = $Detail } }
    if (-not $p) { return (& $no 'ACPI_LEDGER_UNAVAILABLE' 'no ledger path') }
    # the revision record first: it is written after the ledger, so a
    # ledger read after it is never older than a save left it
    $rev = Read-P9SAcpiLedgerRevision $Ctx
    if ($rev.present -and -not $rev.ok) { return (& $no 'ACPI_LEDGER_INCONSISTENT' 'revision record unreadable') }
    $r = Read-StateFile -Path $p
    if (-not $r.ok -and $r.error -eq 'missing') {
        $use = Get-P9SAcpiLedgerUse $Ctx $rev
        if ($use) { return (& $no 'ACPI_LEDGER_MISSING' "absent, but $use") }
        return [pscustomobject]@{ ok = $true; reason = $null; doc = (New-P9SAcpiLedger); detail = 'absent, never used' }
    }
    if (-not $r.ok) { return (& $no 'ACPI_LEDGER_UNREADABLE' "not read ($($r.error))") }
    if ([string]::IsNullOrWhiteSpace($r.text)) { return (& $no 'ACPI_LEDGER_UNREADABLE' 'empty') }
    $d = $null; try { $d = $r.text | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch {}
    if ($null -eq $d) { return (& $no 'ACPI_LEDGER_UNREADABLE' 'not JSON') }
    if (@(Get-P9SJsonDuplicateNames $r.text).Count) { return (& $no 'ACPI_LEDGER_UNREADABLE' 'duplicated name') }
    $bad = Test-P9SAcpiLedgerDoc $d
    if ($bad) { return (& $no 'ACPI_LEDGER_UNREADABLE' $bad) }
    $n = if ($d.Contains('revision')) { [long]$d.revision } else { 0L }
    if ($rev.present) {
        if ($n -lt $rev.revision) { return (& $no 'ACPI_LEDGER_STALE' "revision $n, revision record $($rev.revision)") }
        if ($n -eq $rev.revision -and (Get-P9STextSha256 $r.text) -cne $rev.sha256) { return (& $no 'ACPI_LEDGER_INCONSISTENT' "revision $n with other content") }
    }
    $d.entries = @($d.entries)
    if ($d.Contains('emergency')) { $d.emergency = @($d.emergency) }
    [pscustomobject]@{ ok = $true; reason = $null; doc = $d; detail = "revision $n" }
}
# $true only when the ledger is written, read back unchanged and its
# revision recorded. A failed write is never retried silently: the caller
# then does not dispatch (a budget it spent counts as spent if the ledger
# was written).
function Save-P9SAcpiLedger($Ctx, $Doc) {
    try {
        # always version 2: a version 1 ledger keeps its entries and its
        # revision count, and gains an empty list of emergency requests
        $Doc.schema = 'p9s-acpi-validation-ledger/2'
        if (-not $Doc.Contains('emergency')) { $Doc.emergency = @() }
        $Doc.revision = $(if ($Doc.Contains('revision')) { [long]$Doc.revision } else { 0L }) + 1
        $text = $Doc | ConvertTo-Json -Depth 8
        $chk = $null; try { $chk = $text | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch {}
        if (Test-P9SAcpiLedgerDoc $chk) { return $false }
        $w = Get-Prop $Ctx 'WriteLedger'
        if ($w) { & $w $Ctx.LedgerPath $text } else { Write-StateAtomic -Path $Ctx.LedgerPath -Text $text }
        $back = Read-StateFile -Path $Ctx.LedgerPath
        if (-not $back.ok -or $back.text -cne $text) { return $false }
        $rec = [ordered]@{ schema = 'p9s-acpi-validation-ledger-revision/1'; revision = [long]$Doc.revision; sha256 = (Get-P9STextSha256 $text); utc = [DateTime]::UtcNow.ToString('o') } | ConvertTo-Json
        $wr = Get-Prop $Ctx 'WriteLedgerRevision'
        if ($wr) { & $wr (Get-P9SAcpiLedgerRevisionPath $Ctx) $rec } else { Write-StateAtomic -Path (Get-P9SAcpiLedgerRevisionPath $Ctx) -Text $rec }
        # last, the anchor's mark of the installed folder (p9s-state-init.ps1):
        # a save whose mark is not written is a failed save, and nothing is
        # dispatched after it; a crash before this step leaves the anchor
        # behind the ledger, which state.status accepts (a lower bound)
        $um = Get-Prop $Ctx 'UpdateLedgerMark'
        if ($um -and -not (& $um ([long]$Doc.revision) (Get-P9STextSha256 $text))) { return $false }
        return $true
    } catch { return $false }
}
# Facts about the ledger files for the operator, nothing secret: what the
# reader found, then the size, write time and digest prefix of each file.
# Reads only.
function Get-P9SAcpiLedgerDiagnosis($Ctx, $Read) {
    $parts = foreach ($p in @((Get-Prop $Ctx 'LedgerPath'), (Get-P9SAcpiLedgerRevisionPath $Ctx))) {
        if (-not $p) { continue }
        $n = [IO.Path]::GetFileName([string]$p)
        try {
            if (Test-StateFileAbsent $p) { "$n absent"; continue }
            $i = [IO.FileInfo]::new($p)
            if (-not $i.Exists) { "$n present, not inspected (its attributes cannot be read)"; continue }
            $h = try { (Get-FileSha256 $p).Substring(0, 16) } catch { 'not readable' }
            "$n $($i.Length) bytes, written $($i.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)), sha256 $h..."
        } catch { "$n not inspected ($($_.Exception.GetType().Name))" }
    }
    "$(if ($Read -and $Read.reason) { "$($Read.reason) ($($Read.detail)); " })$(@($parts) -join '; ')"
}
function Get-P9SAcpiEntry($Doc, [string]$Id) { foreach ($e in @($Doc.entries)) { if ([string]$e.authorization_id -ceq $Id) { return $e } }; $null }
function Add-P9SAcpiEvent($E, [string]$What, [string]$Detail) {
    $E.events = @($E.events) + @([ordered]@{ utc = [DateTime]::UtcNow.ToString('o'); what = $What; detail = $Detail })
}
# Unresolved entries for one VM (any VM when $Vm is empty).
function Get-P9SAcpiUnresolved($Doc, [string]$Vm) { @(@($Doc.entries) | Where-Object { -not (Test-P9SAcpiEntryResolved $_) -and (-not $Vm -or [string]$_.target_vm -ceq $Vm) }) }
# The emergency requests of one VM (any VM when $Vm is empty) that no
# session.close has closed, and a new one (recorded before its dispatch).
function Get-P9SAcpiOpenEmergency($Doc, [string]$Vm) { @(@($Doc.emergency) | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -eq $_.closed_utc -and (-not $Vm -or [string]$_.target_vm -ceq $Vm) }) }
function Format-P9SAcpiTime($v) { $d = ConvertTo-P9SAuthTime $v; if ($d) { $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { '-' } }
function Get-P9SAcpiEmergencyRequest($Doc, [string]$Id) { foreach ($q in @($Doc.emergency)) { if ($q -is [System.Collections.IDictionary] -and [string]$q.id -ceq $Id) { return $q } }; $null }
function New-P9SAcpiEmergencyRequest([string]$Vm, [string]$SessionId) {
    $u = [DateTime]::UtcNow
    [ordered]@{ id = 'emergency-' + $u.ToString('yyyyMMddTHHmmssfffZ', [Globalization.CultureInfo]::InvariantCulture) + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        target_vm = $Vm; session_id = $(if ($SessionId) { $SessionId } else { $null }); requested_utc = $u.ToString('o'); phase = 'REQUESTING'; closed_utc = $null; closed_by = $null; events = @() }
}
# The stop request against the ledger: it names the ledger revision that
# recorded its last request (ledger_revision) and, for each VM, the ledger
# record of that request (ledger_requests: an emergency request id, or
# validation:<authorization id>). A ledger older than that revision is not
# the history the request was recorded in (ACPI_LEDGER_STALE); a record the
# ledger does not hold for that VM means the two were changed apart
# (STOP_REQUEST_DIVERGENT). Other saves raise the ledger revision, so a
# ledger at a later revision is the expected case. Empty when they agree.
function Get-P9SAcpiStopLinkReasons($Stop, $Doc) {
    $r = [System.Collections.Generic.List[string]]::new()
    if (-not $Stop -or -not $Doc) { return @() }
    if ($null -ne $Stop.ledger_revision) {
        $n = if ($Doc.Contains('revision')) { [long]$Doc.revision } else { 0L }
        if (-not (Test-P9SAcpiCount $Stop.ledger_revision)) { $r.Add('STOP_REQUEST_DIVERGENT') }
        elseif ([long]$Stop.ledger_revision -gt $n) { $r.Add('ACPI_LEDGER_STALE') }
    }
    if ($null -ne $Stop.ledger_requests) {
        if ($Stop.ledger_requests -isnot [System.Collections.IDictionary]) { $r.Add('STOP_REQUEST_DIVERGENT') }
        else {
            foreach ($vm in @($Stop.ledger_requests.Keys)) {
                $ref = [string]$Stop.ledger_requests[$vm]
                $ok = $false
                if ($ref -clike 'validation:*') { $e = Get-P9SAcpiEntry $Doc $ref.Substring(11); $ok = [bool]($e -and [string]$e.target_vm -ceq $vm -and [int]$e.acpi_used -ge 1) }
                else { $q = Get-P9SAcpiEmergencyRequest $Doc $ref; $ok = [bool]($q -and [string]$q.target_vm -ceq $vm) }
                if (-not $ok -or -not $Stop.acpi.Contains($vm)) { if (-not $r.Contains('STOP_REQUEST_DIVERGENT')) { $r.Add('STOP_REQUEST_DIVERGENT') } }
            }
        }
    }
    @($r)
}
# What the toolkit knows of the ACPI requests already sent to one VM: the
# ledger (the unresolved validation of that VM and its open emergency
# request) and the stop request, which only adds to it. ok only when both
# are readable, agree, and neither records a request. spent: a request was
# sent (or recorded before a dispatch whose outcome is not known).
# uncertain: a record could not be read, or the stop request and the ledger
# disagree, so the history is unknown, which is never "no request sent"
# (SHUTDOWN_HISTORY_UNCERTAIN). entry and ledger: the unresolved validation
# the next request would spend, and the ledger that records it. A context
# without a ledger path has no record to write before a dispatch: its
# history is uncertain.
function Get-P9SAcpiRequestHistory($Ctx, [string]$Vm) {
    $h = [pscustomobject]@{ ok = $false; spent = $null; uncertain = $false; reasons = [System.Collections.Generic.List[string]]::new(); stop = $null; ledger = $null; entry = $null; diagnosis = $null }
    $sq = Read-P9SStopRequestState $Ctx
    if ($sq.present -and -not $sq.ok) { $h.uncertain = $true; $h.reasons.Add('STOP_REQUEST_UNREADABLE') }
    elseif ($sq.ok) {
        $h.stop = $sq.doc
        if ($sq.doc.acpi.Contains($Vm)) { $h.spent = "an ACPI request to $Vm is recorded in this emergency ($($sq.doc.acpi[$Vm])); it is recorded before its dispatch, so the record alone does not show that it reached the VM" }
    }
    if (-not (Get-Prop $Ctx 'LedgerPath')) { $h.uncertain = $true; $h.reasons.Add('ACPI_LEDGER_UNAVAILABLE') }
    else {
        $lg = Read-P9SAcpiLedger $Ctx
        if (-not $lg.ok) { $h.uncertain = $true; $h.reasons.Add($lg.reason); $h.diagnosis = Get-P9SAcpiLedgerDiagnosis $Ctx $lg }
        else {
            $h.ledger = $lg.doc
            # a validation session whose ledger entry no longer matches it
            # (another target, authorization or session): the ledger was
            # changed outside the toolkit, so its history is unknown too
            $sr = Read-P9SSession $Ctx
            if ($sr.ok -and $sr.session -and [string]$sr.session.kind -ceq 'AcpiValidation' -and $sr.session.validation) {
                $bind = @(Get-P9SAcpiBindingReasons $sr.session $lg.doc)
                if ($bind.Count) { $h.uncertain = $true; foreach ($x in $bind) { $h.reasons.Add($x) }; $h.diagnosis = Get-P9SAcpiLedgerDiagnosis $Ctx $null }
            }
            $h.entry = @(Get-P9SAcpiUnresolved $lg.doc $Vm) | Select-Object -Last 1
            if ($h.entry -and [int]$h.entry.acpi_used -ge 1 -and -not $h.spent) {
                $h.spent = if ([string]$h.entry.phase -ceq 'SHUTDOWN_REQUESTING') { "the ACPI validation $($h.entry.authorization_id) recorded its request to $Vm, but its dispatch is not confirmed (phase SHUTDOWN_REQUESTING: no confirmation of the dispatch is recorded)" }
                else { "the ACPI validation $($h.entry.authorization_id) already sent its request to $Vm (phase $($h.entry.phase))" }
            }
            # an emergency request the ledger records and no session.close
            # has closed: spent, whether or not the stop request still exists
            $q = @(Get-P9SAcpiOpenEmergency $lg.doc $Vm) | Select-Object -Last 1
            if ($q -and -not $h.spent) {
                $h.spent = "an emergency ACPI request to $Vm is recorded in the ledger ($($q.id), phase $($q.phase)$(if ([string]$q.phase -ceq 'REQUESTING') { ': its dispatch is not confirmed' })); it ends only when a session.close observes $Vm off"
            }
            if ($sq.ok) {
                $lr = @(Get-P9SAcpiStopLinkReasons $sq.doc $lg.doc)
                if ($lr.Count) {
                    $h.uncertain = $true; foreach ($x in $lr) { $h.reasons.Add($x) }
                    $h.diagnosis = "the stop request records ledger revision $(if ($null -ne $sq.doc.ledger_revision) { $sq.doc.ledger_revision } else { '-' }) and the requests $(@(if ($sq.doc.ledger_requests -is [System.Collections.IDictionary]) { foreach ($k in $sq.doc.ledger_requests.Keys) { "$k $($sq.doc.ledger_requests[$k])" } }) -join ', '); the ledger is at revision $(if ($lg.doc.Contains('revision')) { $lg.doc.revision } else { 0 }); $(Get-P9SAcpiLedgerDiagnosis $Ctx $null)"
                }
            }
        }
    }
    if ($h.spent) { $h.reasons.Insert(0, 'ACPI_ALREADY_REQUESTED') }
    if ($h.uncertain) { $h.reasons.Add('SHUTDOWN_HISTORY_UNCERTAIN') }
    $h.ok = -not $h.spent -and -not $h.uncertain
    $h
}
# The end of an emergency ACPI request (emergency.acpi-shutdown): off,
# aborted or unresolved, in the validation entry that counted it as its own,
# or in the emergency request -RequestId of the ledger (which stays open
# until a session.close). -Locked: the caller holds the coordinator lock.
function Set-P9SAcpiAfterEmergency($Ctx, [string]$Vm, [string]$Phase, [switch]$Locked, [string]$RequestId) {
    if (-not (Get-Prop $Ctx 'LedgerPath')) { return $true }
    $lock = if ($Locked) { $null } else { Enter-P9SLock $Ctx 2000 }
    if (-not $Locked -and -not $lock) { return $false }
    try {
        $lg = Read-P9SAcpiLedger $Ctx
        if (-not $lg.ok) { return $false }
        if ($RequestId) {
            $q = Get-P9SAcpiEmergencyRequest $lg.doc $RequestId
            if (-not $q -or $null -ne $q.closed_utc -or [string]$q.target_vm -cne $Vm) { return $false }
            $q.phase = switch ($Phase) { 'OFF_CONFIRMED' { 'OFF_OBSERVED' } 'OFF_ABNORMAL' { 'ABORTED_OBSERVED' } 'REQUESTED' { 'REQUESTED' } default { 'UNRESOLVED' } }
            Add-P9SAcpiEvent $q 'emergency-result' $Phase
            return (Save-P9SAcpiLedger $Ctx $lg.doc)
        }
        $e = @(@($lg.doc.entries) | Where-Object { [string]$_.target_vm -ceq $Vm -and [string]$_.acpi_source -ceq 'emergency' -and [string]$_.phase -ceq 'SHUTDOWN_REQUESTING' }) | Select-Object -Last 1
        if (-not $e) { return $true }
        $e.phase = $Phase; Add-P9SAcpiEvent $e 'emergency-result' $Phase
        return (Save-P9SAcpiLedger $Ctx $lg.doc)
    } finally { if ($lock) { $lock.Dispose() } }
}

# ------------------------------------------------------------ helpers
function Test-P9SAcpiLive($Ctx) { [bool](Get-Prop $Ctx 'AcpiValidationLive') }
# The binding of a validation session, from files only: its stored
# authorization names an allowed target, and the ledger entry of that
# authorization names the same target, the same file and this session. A
# session or ledger edited after the open (another target, another
# authorization) is refused.
function Get-P9SAcpiBindingReasons($Session, $LedgerDoc) {
    $r = [System.Collections.Generic.List[string]]::new()
    $au = $Session.validation
    if (-not (Get-P9SAcpiValidationTarget ([string]$au.target_vm))) { $r.Add('ACPI_TARGET_NOT_ALLOWED') }
    $e = Get-P9SAcpiEntry $LedgerDoc ([string]$au.authorization_id)
    if (-not $e) { $r.Add('ACPI_LEDGER_ENTRY_MISSING') }
    else {
        if ([string]$e.target_vm -cne [string]$au.target_vm) { $r.Add('ACPI_TARGET_MISMATCH') }
        if ([string]$e.authorization_sha256 -cne [string]$au.authorization_sha256 -or [string]$e.session_id -cne [string]$Session.session_id) { $r.Add('ACPI_AUTHORIZATION_MISMATCH') }
    }
    @($r)
}
# The default: nothing live without a valid owner authorization. acpi.open
# needs a valid authorization file inside its time window; every later
# live step an open validation session bound to one
# (Get-P9SAcpiBindingReasons), inside the window of its stored copy. Reads
# files only (no VirtualBox, no lock). Returns the reasons and the bound
# target. Recovery stays available: acpi.confirm-off, acpi.finalize and the
# emergency path are not live steps.
function Get-P9SAcpiUnauthorized($Ctx, [hashtable]$Request) {
    $a = [string]$Request.Action
    $no = { param([string[]]$Why) [pscustomobject]@{ reasons = @($Why); vm = $null } }
    $now = Get-P9SUtcNow $Ctx
    if ($a -ceq 'acpi.open') {
        $au = Read-P9SAcpiAuthorization -Path ([string]$Request.Authorization) -KitDir (Split-Path -Parent $Ctx.ThresholdsPath)
        if (-not $au.ok) { return (& $no $au.reasons) }
        $w = Test-P9SAcpiAuthorizationTime $au.auth $now $Ctx
        if ($w) { return (& $no $w) }
        return [pscustomobject]@{ reasons = @(); vm = [string]$au.auth.target_vm }
    }
    if ($a -cin 'acpi.start', 'acpi.observe', 'acpi.shutdown', 'acpi.integrity') {
        $sr = Read-P9SSession $Ctx
        if (-not $sr.ok) { return (& $no 'SESSION_UNREADABLE') }
        if (-not $sr.session -or [string]$sr.session.kind -cne 'AcpiValidation' -or -not $sr.session.validation) { return (& $no 'ACPI_VALIDATION_SESSION_MISSING') }
        $lg = Read-P9SAcpiLedger $Ctx
        if (-not $lg.ok) { return (& $no @($lg.reason, 'SHUTDOWN_HISTORY_UNCERTAIN')) }
        $bind = @(Get-P9SAcpiBindingReasons $sr.session $lg.doc)
        if ($bind.Count) { return (& $no $bind) }
        $w = Test-P9SAcpiAuthorizationTime $sr.session.validation $now $Ctx
        if ($w) { return (& $no $w) }
        return [pscustomobject]@{ reasons = @(); vm = [string]$sr.session.validation.target_vm }
    }
    [pscustomobject]@{ reasons = @(); vm = $null }
}
# The configuration record of a target, by its role in the local
# configuration (vm_config_reference.debian or .ubuntu).
function Get-P9SAcpiReferencePath($Ctx, $Target) {
    if (-not $Target -or -not $Ctx.Config -or -not $Ctx.Config.vm_config_reference) { return $null }
    $v = $Ctx.Config.vm_config_reference.($Target.role)
    if ($v) { [string]$v } else { $null }
}
# Processes of running VirtualBox VMs on the whole host (any VM, any
# project), from the Windows process list, not from VirtualBox: there must
# be none when the session opens and when the start is dispatched. An
# unknown count refuses.
function Get-P9SAcpiHostVmReasons($Ctx) {
    $h = Get-Prop $Ctx 'CountVmProcesses'
    $n = $null
    if ($h) { try { $n = & $h } catch { $n = $null } }
    if ($n -isnot [int]) { return @('VM_PROCESSES_UNKNOWN') }
    if ($n -gt 0) { return @("VM_PROCESS_RUNNING:$n") }
    @()
}
# The validation session, the ledger and its entry, with every reason found.
function Get-P9SAcpiBundle($Ctx) {
    $b = [pscustomobject]@{ reasons = [System.Collections.Generic.List[string]]::new(); session = $null; ledger = $null; entry = $null; auth = $null }
    $sr = Read-P9SSession $Ctx
    if (-not $sr.ok) { $b.reasons.Add('SESSION_UNREADABLE') }
    elseif (-not $sr.session -or [string]$sr.session.kind -cne 'AcpiValidation' -or -not $sr.session.validation) { $b.reasons.Add('ACPI_VALIDATION_SESSION_MISSING') }
    else { $b.session = $sr.session; $b.auth = $sr.session.validation }
    $lg = Read-P9SAcpiLedger $Ctx
    if (-not $lg.ok) { $b.reasons.Add($lg.reason); $b.reasons.Add('SHUTDOWN_HISTORY_UNCERTAIN') } else { $b.ledger = $lg.doc }
    if ($b.ledger -and $b.auth) {
        $b.entry = Get-P9SAcpiEntry $b.ledger ([string]$b.auth.authorization_id)
        foreach ($x in @(Get-P9SAcpiBindingReasons $b.session $b.ledger)) { $b.reasons.Add($x) }
    }
    $b
}
# One fresh observation of the target, with its freshness and the state
# it must be in; adds reasons, returns the observation.
function Test-P9SAcpiTarget($Ctx, [string]$Vm, [string]$Purpose, [string]$Want, $Reasons) {
    $o = Get-P9SVmObservation $Ctx $Vm $Purpose
    $f = Test-P9SVmObservation -Observation $o -NowQpc ([long](& $Ctx.NowQpc)) -QpcFrequency $Ctx.QpcFrequency -Vm $Vm
    foreach ($r in $f.reasons) { $Reasons.Add($r) }
    if ($f.ok -and $Want -and $o.state -cne $Want) { $Reasons.Add("VM_NOT_$($Want.ToUpperInvariant()):$($o.state)") }
    $o
}
# The checks of every progressing action, again at each checkpoint: the
# monitor (halts recorded), the session, the stop request, VirtualBox and
# the authorization window.
function Test-P9SAcpiConditions($Ctx, $B, $Res, [double]$MinAvailableMb = 0, [switch]$ForShutdown) {
    $reasons = [System.Collections.Generic.List[string]]::new()
    $g = Get-P9SGate $Ctx
    $Res.status = $g.status; $Res.run_id = $g.run_id
    if ($B.session) { $B.session = Update-P9SHalt $Ctx $B.session $g $Res }
    if ($B.session -and [string]$B.session.lifecycle -cne 'ACTIVE') { $reasons.Add("SESSION_$($B.session.lifecycle)") }
    if ($B.session -and $g.run_id -and $g.run_id -ne $B.session.monitor_run_id) { $reasons.Add('MONITOR_RUN_CHANGED') }
    $e = Test-P9SAcpiValidationState -Text $g.text -NowQpc (& $Ctx.NowQpc) -QpcFrequency $Ctx.QpcFrequency -IsMonitorAlive $Ctx.IsMonitorAlive -MinAvailableMb $MinAvailableMb -ForShutdown:$ForShutdown
    foreach ($r in $e.reasons) { $reasons.Add($r) }
    if (-not (Test-StateFileAbsent $Ctx.StopRequestPath)) { $reasons.Add('EMERGENCY_STOP_REQUESTED') }
    # an open emergency request halts the validation like its stop request,
    # also when the stop request was lost
    if ($B.ledger -and @(Get-P9SAcpiOpenEmergency $B.ledger '').Count) { $reasons.Add('EMERGENCY_REQUEST_OPEN') }
    foreach ($r in (Get-P9SVBoxGate $Ctx).reasons) { $reasons.Add($r) }
    if ($B.auth) { $w = Test-P9SAcpiAuthorizationTime $B.auth (Get-P9SUtcNow $Ctx) $Ctx; if ($w) { $reasons.Add($w) } }
    # the persistent state, still READY for the installation the action started on
    if ([string](Get-Prop $Res 'state_status') -ceq 'READY') { foreach ($r in @(Get-P9SStateGateReasons $Ctx $Res)) { $reasons.Add($r) } }
    [pscustomobject]@{ ok = ($reasons.Count -eq 0); reasons = @($reasons); gate = $g; eligibility = $e }
}
function Add-P9SAcpiReasons($List, $Items) { foreach ($r in @($Items)) { if ($r -and -not $List.Contains([string]$r)) { $List.Add([string]$r) } } }
# The ledger first, then the session. -BeforeDispatch: when the ledger
# cannot be written nothing else is written either (no in-flight record is
# left for a dispatch that will not happen).
function Save-P9SAcpiState($Ctx, $B, [switch]$BeforeDispatch) {
    $ok = Save-P9SAcpiLedger $Ctx $B.ledger
    if (-not $ok -and $BeforeDispatch) { return $false }
    try { Save-P9SSession $Ctx $B.session } catch { $ok = $false }
    $ok
}

# ------------------------------------------------------------ entry
function Invoke-P9SValidation($Ctx, [hashtable]$Request, $V, $Res) {
    $a = [string]$Request.Action; $dry = [bool]$Request.DryRun
    $Res.vm = $null
    if ($a -ceq 'acpi.preflight') { return (Invoke-P9SAcpiPreflight $Ctx $Request $V $Res) }
    # a context with the live path switched off: refused before anything is
    # read, so that it makes no VirtualBox call
    if ($a -cne 'acpi.confirm-off' -and -not $dry -and -not (Test-P9SAcpiLive $Ctx)) {
        Set-P9SRefused $Res @('ACPI_VALIDATION_LIVE_DISABLED') $null
        $Res.lines.Add("the live path of the restricted ACPI validation is switched off in this context; -DryRun shows what $a would do.")
        Add-P9SAudit -Ctx $Ctx -Res $Res -Request $Request -V $V
        return $Res
    }
    $na = Get-P9SAcpiUnauthorized $Ctx $Request
    if ($na.reasons.Count) {
        Set-P9SRefused $Res @($na.reasons) $null
        $Res.lines.Add("no valid owner authorization is bound to $a$(if ($a -ceq 'acpi.open') { ' (the authorization file is not valid or not in its window)' } else { ' (no ACPI validation session bound to a valid authorization in its window is open)' }): nothing was read from VirtualBox and nothing was sent")
        if (@($na.reasons | Where-Object { $_ -clike 'ACPI_LEDGER_*' }).Count) {
            $Res.lines.Add('the ledger cannot establish the request history (SHUTDOWN_HISTORY_UNCERTAIN): no ACPI request is sent through the toolkit, neither by the validation nor by emergency.acpi-shutdown. emergency.status and emergency.wait-off still read the VM state (read only); the ledger is kept as it is and the operator decides outside the coordinator.')
        } elseif ($a -ceq 'acpi.shutdown') { $Res.lines.Add('the validation request is not available now; to shut the VM down use emergency.acpi-shutdown (one request; it knows whether this validation already sent one)') }
        Add-P9SAudit -Ctx $Ctx -Res $Res -Request $Request -V $V
        return $Res
    }
    $Res.vm = $na.vm
    $hold = [pscustomobject]@{ lock = (Enter-P9SLock $Ctx 0) }
    if (-not $hold.lock) {
        Set-P9SRefused $Res @('COORDINATOR_BUSY') $null
        Add-P9SAudit -Ctx $Ctx -Res $Res -Request $Request -V $V
        return $Res
    }
    try {
        # the persistent state again under the lock, before the ledger or the
        # session is read for a decision (coordinator-lib.ps1)
        $sgr = @(if ([string](Get-Prop $Res 'state_status') -ceq 'READY') { Get-P9SStateGateReasons $Ctx $Res })
        if ($sgr.Count) {
            Set-P9SRefused $Res $sgr $null
            $Res.lines.Add("the persistent state changed before the lock was taken: $a is refused and nothing was written or sent")
            return $Res
        }
        switch -CaseSensitive ($a) {
            'acpi.open' { $null = Invoke-P9SAcpiOpen $Ctx $Request $Res }
            'acpi.start' { $null = Invoke-P9SAcpiStart $Ctx $Request $Res }
            'acpi.observe' { $null = Invoke-P9SAcpiObserve $Ctx $Request $Res }
            'acpi.shutdown' { $null = Invoke-P9SAcpiShutdown $Ctx $Request $Res $hold }
            'acpi.confirm-off' { $null = Invoke-P9SAcpiConfirmOff $Ctx $Request $Res $hold }
            'acpi.integrity' { $null = Invoke-P9SAcpiIntegrity $Ctx $Request $Res }
            'acpi.finalize' { $null = Invoke-P9SAcpiFinalize $Ctx $Request $Res }
        }
    } catch {
        if (-not $Res.outcome -or $Res.outcome -in 'DISPATCHED', 'DONE') { $Res.outcome = 'FAILED' }
        $Res.reasons.Add('ACPI_VALIDATION_INTERNAL_ERROR'); $Res.lines.Add("internal error: $($_.Exception.Message)")
    } finally { if ($hold.lock) { $hold.lock.Dispose(); $hold.lock = $null } }
    Add-P9SAudit -Ctx $Ctx -Res $Res -Request $Request -V $V
    $Res
}

# ------------------------------------------------------------ preflight
function Invoke-P9SAcpiPreflight($Ctx, [hashtable]$Request, $V, $Res) {
    $cap = Get-P9SAcpiValidationCapability
    $lim = Get-P9SAcpiValidationLimits
    $live = Test-P9SAcpiLive $Ctx
    $Res.lines.Add("capability $($cap.name): live path $(if ($live) { 'enabled only inside a session opened with a valid owner authorization' } else { 'SWITCHED OFF in this context (dry runs only)' }); targets $(@((Get-P9SAcpiValidationTargets).Keys) -join ', '), one per session, named by the authorization; one start, one ACPI request")
    # the target comes only from a valid authorization: without one no VM
    # state is read
    $minMb = [double]$lim.provisional_min_available_mib
    $au = $null; $tg = $null
    if ($Request.Authorization) {
        $au = Read-P9SAcpiAuthorization -Path ([string]$Request.Authorization) -KitDir (Split-Path -Parent $Ctx.ThresholdsPath)
        if ($au.ok) {
            $tg = Get-P9SAcpiValidationTarget ([string]$au.auth.target_vm)
            $w = Test-P9SAcpiAuthorizationTime $au.auth (Get-P9SUtcNow $Ctx) $Ctx
            $Res.lines.Add("authorization $($au.id) ($($au.auth.schema)): valid$(if ($w) { ", but $w (outside its window it names no target: no VM state is read)" } else { '' }); target $($tg.vm); window $($au.auth.valid_from_utc) to $($au.auth.expires_utc); actions $(@($au.auth.permitted_actions) -join ' '); memory minimum $($au.auth.min_available_mib) MiB, approved for this session")
            if ($w) { $Res.reasons.Add($w); $tg = $null } else { $Res.vm = $tg.vm }
            $minMb = [double]$au.auth.min_available_mib
        } else { $Res.lines.Add("authorization: NOT VALID ($($au.reasons -join ', ')); no target, no VM state read"); Add-P9SAcpiReasons $Res.reasons $au.reasons }
    } else { $Res.lines.Add('authorization: none given (-Authorization <file>); a session cannot open without one, and without one no target is chosen and no VM state is read'); $Res.reasons.Add('AUTHORIZATION_MISSING') }
    $lg = Read-P9SAcpiLedger $Ctx
    if (-not $lg.ok) { $Res.lines.Add("ledger: $($lg.reason) ($($lg.detail)) -> FAIL"); $Res.reasons.Add($lg.reason) }
    else {
        $un = @(Get-P9SAcpiUnresolved $lg.doc '')
        $Res.lines.Add("ledger: $(@($lg.doc.entries).Count) earlier validations, $($un.Count) unresolved -> $(if ($un.Count) { 'FAIL' } else { 'PASS' })")
        if ($un.Count) { $Res.reasons.Add('ACPI_VALIDATION_UNRESOLVED_PREVIOUS') }
        $oq = @(Get-P9SAcpiOpenEmergency $lg.doc '')
        if ($oq.Count) { $Res.lines.Add("ledger: open emergency ACPI requests to $(@($oq | ForEach-Object { [string]$_.target_vm }) -join ', ') -> FAIL (a session.close that observes the VM off closes them)"); $Res.reasons.Add('EMERGENCY_REQUEST_OPEN') }
        if ($Request.Authorization -and $au -and $au.ok -and (Get-P9SAcpiEntry $lg.doc $au.id)) { $Res.lines.Add("authorization $($au.id) was already used -> FAIL"); $Res.reasons.Add('AUTHORIZATION_ALREADY_USED') }
    }
    $sr = Read-P9SSession $Ctx
    $Res.lines.Add("session: $(if (-not $sr.ok) { 'UNREADABLE' } elseif ($sr.session) { "$($sr.session.session_id) kind $($sr.session.kind) $($sr.session.lifecycle)" } else { 'none' })")
    $g = Get-P9SGate $Ctx; $Res.status = $g.status; $Res.run_id = $g.run_id
    $e = Test-P9SAcpiValidationState -Text $g.text -NowQpc (& $Ctx.NowQpc) -QpcFrequency $Ctx.QpcFrequency -IsMonitorAlive $Ctx.IsMonitorAlive -MinAvailableMb $minMb
    $Res.lines.Add("monitor: status $(if ($e.status) { $e.status } else { '-' }), run $(if ($e.run_id) { $e.run_id } else { '-' }); commit $(if (Test-Finite $e.commit_pct) { ([double]$e.commit_pct).ToString('F1', [Globalization.CultureInfo]::InvariantCulture) + ' %' } else { '-' }); available $(if (Test-Finite $e.avail_mb) { [math]::Round([double]$e.avail_mb) } else { '-' }) MiB (minimum $minMb MiB before the start and while observing, $(if ($tg) { 'from the authorization' } else { 'the lowest the code accepts; the authorization sets the session value' }); validation only)")
    $Res.lines.Add("paging: $(if ($e.paging_calibration) { $e.paging_calibration } else { '-' }) (recorded, never a paging pass; normal READY stays unavailable)")
    $Res.lines.Add("$($e.state)$(if (-not $e.ok) { ': ' + ($e.reasons -join ', ') })")
    Add-P9SAcpiReasons $Res.reasons $e.reasons
    $hv = @(Get-P9SAcpiHostVmReasons $Ctx)
    $Res.lines.Add("VirtualBox VM processes on the host (any VM, Windows process list): $(if ($hv.Count) { "$($hv -join ', ') -> FAIL" } else { 'none -> PASS' })")
    Add-P9SAcpiReasons $Res.reasons $hv
    $vg = Get-P9SVBoxGate $Ctx
    $Res.lines.Add("VirtualBox API: $($vg.text) -> $(if ($vg.ok) { 'PASS' } else { 'FAIL (no VirtualBox query is made)' })")
    Add-P9SAcpiReasons $Res.reasons $vg.reasons
    if (-not $tg) { $Res.lines.Add('target: not read (no valid authorization names one)') }
    elseif ($vg.ok) {
        $tr = [System.Collections.Generic.List[string]]::new()
        $o = Test-P9SAcpiTarget $Ctx $tg.vm 'preflight' 'off' $tr
        $Res.lines.Add("target: $(Format-P9SVmObservation $o) -> $(if ($tr.Count) { 'FAIL' } else { 'PASS' })")
        Add-P9SAcpiReasons $Res.reasons $tr
    }
    if ($tg) {
        $ref = Get-P9SAcpiReferencePath $Ctx $tg
        $Res.lines.Add("configuration reference ($($tg.role)): $(if ($ref -and (Test-Path -LiteralPath $ref)) { "$([IO.Path]::GetFileName($ref)) -> PASS" } else { 'not configured or missing -> FAIL' })")
        if (-not ($ref -and (Test-Path -LiteralPath $ref))) { $Res.reasons.Add('ACPI_REFERENCE_MISSING') }
    } else { $Res.lines.Add('configuration reference: not checked (no target)') }
    $Res.lines.Add("ACPI VALIDATION PREFLIGHT: $(if ($Res.reasons.Count) { 'NOT READY TO OPEN' } else { 'all checks passed' }); live path $(if ($live) { 'enabled with a valid authorization' } else { 'SWITCHED OFF' })")
    $Res.outcome = 'DONE'
    Add-P9SAudit -Ctx $Ctx -Res $Res -Request $Request -V $V
    $Res
}

# ------------------------------------------------------------ open
function Invoke-P9SAcpiOpen($Ctx, [hashtable]$Request, $Res) {
    $dry = [bool]$Request.DryRun
    $reasons = [System.Collections.Generic.List[string]]::new()
    $au = Read-P9SAcpiAuthorization -Path ([string]$Request.Authorization) -KitDir (Split-Path -Parent $Ctx.ThresholdsPath)
    Add-P9SAcpiReasons $reasons $au.reasons
    # the session's one target: the one its authorization names, for good
    $tg = if ($au.ok) { Get-P9SAcpiValidationTarget ([string]$au.auth.target_vm) } else { $null }
    $target = if ($tg) { $tg.vm } else { $null }
    if (-not $target) { Add-P9SAcpiReasons $reasons @('AUTHORIZATION_TARGET_NOT_ALLOWED') }
    if ($au.ok) {
        $w = Test-P9SAcpiAuthorizationTime $au.auth (Get-P9SUtcNow $Ctx) $Ctx; if ($w) { $reasons.Add($w) }
        if (@($au.auth.permitted_actions) -cnotcontains 'acpi.open') { $reasons.Add('ACTION_NOT_AUTHORIZED:acpi.open') }
    }
    $lg = Read-P9SAcpiLedger $Ctx
    if (-not $lg.ok) { $reasons.Add($lg.reason) }
    else {
        if ($au.ok -and (Get-P9SAcpiEntry $lg.doc $au.id)) { $reasons.Add('AUTHORIZATION_ALREADY_USED') }
        if (@(Get-P9SAcpiUnresolved $lg.doc '').Count) { $reasons.Add('ACPI_VALIDATION_UNRESOLVED_PREVIOUS') }
        if (@(Get-P9SAcpiOpenEmergency $lg.doc '').Count) { $reasons.Add('EMERGENCY_REQUEST_OPEN') }
    }
    $sr = Read-P9SSession $Ctx
    $sess = $null
    if (-not $sr.ok) { $reasons.Add('SESSION_UNREADABLE') } else { $sess = $sr.session }
    if ($sess -and $sess.session_id -and [string]$sess.lifecycle -ceq 'ACTIVE') { $reasons.Add('SESSION_ALREADY_OPEN') }
    if ($sess -and [string]$sess.kind -ceq 'AcpiValidation' -and [string]$sess.lifecycle -cne 'CLOSED') { $reasons.Add('ACPI_VALIDATION_NOT_FINALIZED') }
    if ($sess -and $sess.inflight) { $reasons.Add('INFLIGHT_UNRESOLVED') }
    if (-not (Test-StateFileAbsent $Ctx.StopRequestPath)) { $reasons.Add('STOP_REQUEST_PENDING') }
    $g = Get-P9SGate $Ctx; $Res.status = $g.status; $Res.run_id = $g.run_id
    if ($sr.ok) { $sess = Update-P9SHalt $Ctx $sess $g $Res }
    $ackOk = $false
    if ($sess -and $sess.halt) {
        if ($g.run_id -and $g.run_id -eq [string]$sess.halt.monitor_run_id) { $reasons.Add('STOP_REQUIRES_NEW_MONITOR_RUN') }
        if ([string]$sess.halt.status -eq 'ABORT_REQUIRED' -and -not $sess.halt.acknowledged) {
            if ([string]$Request.AcknowledgeAbort -cne [string]$sess.halt.abort_id) { $reasons.Add('ABORT_NOT_ACKNOWLEDGED') } else { $ackOk = $true }
        }
    }
    $minMb = if ($au.ok) { [double]$au.auth.min_available_mib } else { [double](Get-P9SAcpiValidationLimits).provisional_min_available_mib }
    $e = Test-P9SAcpiValidationState -Text $g.text -NowQpc (& $Ctx.NowQpc) -QpcFrequency $Ctx.QpcFrequency -IsMonitorAlive $Ctx.IsMonitorAlive -MinAvailableMb $minMb
    Add-P9SAcpiReasons $reasons $e.reasons
    Add-P9SAcpiReasons $reasons (Get-P9SAcpiHostVmReasons $Ctx)
    $vg = Get-P9SVBoxGate $Ctx
    Add-P9SAcpiReasons $reasons $vg.reasons
    $states = [ordered]@{}
    if ($vg.ok -and $target) {
        $o = Test-P9SAcpiTarget $Ctx $target 'session' 'off' $reasons
        $states[$target] = $o.state
        if ($ackOk) { foreach ($n in Get-P9SVmNames) { if ($n -cne $target) { $x = Get-P9SVmObservation $Ctx $n 'session'; $states[$n] = $x.state; if ($x.state -cne 'off') { $reasons.Add('VMS_NOT_OFF') } } } }
    }
    if ($reasons.Count) { Set-P9SRefused $Res @($reasons) $g; return $Res }
    if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: would open an ACPI validation session for $target on monitor run $($g.run_id) with authorization $($au.id) (one start, one ACPI request, until $($au.auth.expires_utc))"); return $Res }
    $prev = if ($sess) { $sess.halt } else { $null }
    if ($ackOk) { $prev.acknowledged = $true; $prev.acknowledged_utc = [DateTime]::UtcNow.ToString('o') }
    $new = New-P9SSessionRecord 'AcpiValidation' $g.run_id 'ACTIVE'
    $new.expected_vm = [ordered]@{ $target = 'off' }; $new.previous_halt = $prev
    $new.validation = $au.auth
    $entry = [ordered]@{
        authorization_id = $au.id; authorization_sha256 = $au.sha256; authorization_schema = $au.auth.schema; session_id = $new.session_id; target_vm = $target; monitor_run_id = $g.run_id
        opened_utc = [DateTime]::UtcNow.ToString('o'); valid_from_utc = $au.auth.valid_from_utc; expires_utc = $au.auth.expires_utc; min_available_mib = $au.auth.min_available_mib
        startups_used = 0; acpi_used = 0; acpi_source = $null; phase = 'OPEN'; deadline_utc = $null; integrity = $null; outcome = $null; finalized_utc = $null; events = @()
    }
    Add-P9SAcpiEvent $entry 'opened' "monitor run $($g.run_id); commit $([math]::Round([double]$e.commit_pct, 1)) %; available $([math]::Round([double]$e.avail_mb)) MiB (minimum $($au.auth.min_available_mib) MiB)"
    $lg.doc.entries = @($lg.doc.entries) + @($entry)
    # the ledger first: if the session record then fails, the
    # authorization is spent and nothing can start
    if (-not (Save-P9SAcpiLedger $Ctx $lg.doc)) { Set-P9SRefused $Res @('EVIDENCE_WRITE_FAILED') $g; $Res.lines.Add('the ledger could not be written; no session opened'); return $Res }
    try { Save-P9SSession $Ctx $new } catch { $Res.outcome = 'FAILED'; $Res.reasons.Add('EVIDENCE_WRITE_FAILED'); $Res.lines.Add("the session record could not be written; authorization $($au.id) is spent and no start is possible with it"); return $Res }
    $Res.session = $new.session_id; $Res.outcome = 'DONE'
    $Res.lines.Add("ACPI validation session $($new.session_id) opened on monitor run $($g.run_id): authorization $($au.id), target $target, one start, one ACPI request, until $($au.auth.expires_utc); $($e.state), paging $($e.paging_calibration)$(if ($ackOk) { "; abort $($prev.abort_id) acknowledged" })")
    $Res
}

# ------------------------------------------------------------ start
function Invoke-P9SAcpiStart($Ctx, [hashtable]$Request, $Res) {
    $dry = [bool]$Request.DryRun
    $b = Get-P9SAcpiBundle $Ctx
    $reasons = [System.Collections.Generic.List[string]]::new(); Add-P9SAcpiReasons $reasons $b.reasons
    if ($b.session) { $Res.session = $b.session.session_id; if ($b.session.inflight) { $reasons.Add('INFLIGHT_UNRESOLVED') } }
    if ($b.auth -and @($b.auth.permitted_actions) -cnotcontains 'acpi.start') { $reasons.Add('ACTION_NOT_AUTHORIZED:acpi.start') }
    if ($b.entry -and $b.auth -and [int]$b.entry.startups_used -ge [int]$b.auth.max_startups) { $reasons.Add('ACPI_STARTUP_BUDGET_EXHAUSTED') }
    $minMb = if ($b.auth) { [double]$b.auth.min_available_mib } else { [double](Get-P9SAcpiValidationLimits).provisional_min_available_mib }
    $c = Test-P9SAcpiConditions $Ctx $b $Res -MinAvailableMb $minMb
    Add-P9SAcpiReasons $reasons $c.reasons
    Add-P9SAcpiReasons $reasons (Get-P9SAcpiHostVmReasons $Ctx)
    $target = if ($b.auth) { [string]$b.auth.target_vm } else { $null }
    $o = $null
    if ($target -and (Get-P9SVBoxGate $Ctx).ok) { $o = Test-P9SAcpiTarget $Ctx $target 'start' 'off' $reasons }
    if ($reasons.Count) { Set-P9SRefused $Res @($reasons) $c.gate; return $Res }
    # last check, immediately before the dispatch: the monitor and the host
    # VM processes again, and the observation must still be fresh
    $c2 = Test-P9SAcpiConditions $Ctx $b $Res -MinAvailableMb $minMb
    $hv = @(Get-P9SAcpiHostVmReasons $Ctx)
    $f = Test-P9SVmObservation -Observation $o -NowQpc ([long](& $Ctx.NowQpc)) -QpcFrequency $Ctx.QpcFrequency -Vm $target
    if (-not $c2.ok -or -not $f.ok -or $hv.Count) { Set-P9SRefused $Res (@('STATE_CHANGED_BEFORE_DISPATCH') + @($c2.reasons) + @($f.reasons) + $hv) $c2.gate; return $Res }
    if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: would start $target once (VBoxManage $((Get-VBoxStartArgs $target) -join ' ')); the start budget would then be spent"); return $Res }
    # the budget is spent before the dispatch
    $b.entry.startups_used = [int]$b.entry.startups_used + 1; $b.entry.phase = 'STARTING'
    Add-P9SAcpiEvent $b.entry 'start-dispatching' "observed $($o.state) at $($o.observed_utc)"
    $b.session.inflight = [ordered]@{ action = 'acpi.start'; vm = $target; pid = $Ctx.Pid; start_ticks = $Ctx.ProcessStartTicks; utc = [DateTime]::UtcNow.ToString('o') }
    if (-not (Save-P9SAcpiState $Ctx $b -BeforeDispatch)) { Set-P9SRefused $Res @('EVIDENCE_WRITE_FAILED') $c2.gate; $Res.lines.Add("the ledger or the session could not be written: $target not started (the start budget counts as spent if the ledger was written)"); return $Res }
    try {
        Invoke-P9SDispatch $Ctx $Res 'vm.start' @($target)
        $Res.dispatched = 1; $Res.outcome = 'DISPATCHED'
        $b.entry.phase = 'RUNNING'; $b.session.expected_vm[$target] = 'running'
        Add-P9SAcpiEvent $b.entry 'started' 'VBoxManage startvm completed'
        $Res.lines.Add("started $target (the only start of this validation)")
    } catch {
        $Res.outcome = 'FAILED'; $Res.reasons.Add('DISPATCH_FAILED')
        $Res.lines.Add("start of $target failed ($($_.Exception.Message)); the start budget is spent")
        $b.entry.phase = 'START_UNCERTAIN'
        if ((Get-P9SVBoxGate $Ctx).ok) {
            $x = Get-P9SVmObservation $Ctx $target 'reconcile'
            if ($x.observed -and $x.state -ceq 'off') { $b.entry.phase = 'START_FAILED'; $b.session.expected_vm[$target] = 'off' }
            elseif ($x.observed -and $x.state -ceq 'running') { $b.entry.phase = 'RUNNING'; $b.session.expected_vm[$target] = 'running' }
            $Res.lines.Add("after the failure: $(Format-P9SVmObservation $x)")
        }
        Add-P9SAcpiEvent $b.entry 'start-failed' $b.entry.phase
        if ($b.entry.phase -ceq 'START_UNCERTAIN') { $Res.reasons.Add('ACPI_VALIDATION_UNRESOLVED') }
    }
    $g2 = Get-P9SGate $Ctx
    $b.session = Update-P9SHalt $Ctx $b.session $g2 $Res
    $b.session.inflight = $null
    if (-not (Save-P9SAcpiState $Ctx $b)) { $Res.reasons.Add('EVIDENCE_WRITE_FAILED'); $Res.lines.Add('the outcome of the start could not be recorded; the ledger keeps the earlier phase (the budget stays spent)') }
    if ([string]$b.session.lifecycle -like 'HALTED*') { $Res.lines.Add("the monitor halted the session during the start: no further validation step; shut $target down with emergency.acpi-shutdown") }
    $Res
}

# ------------------------------------------------------------ observe
function Invoke-P9SAcpiObserve($Ctx, [hashtable]$Request, $Res) {
    $dry = [bool]$Request.DryRun
    $b = Get-P9SAcpiBundle $Ctx
    $reasons = [System.Collections.Generic.List[string]]::new(); Add-P9SAcpiReasons $reasons $b.reasons
    if ($b.session) { $Res.session = $b.session.session_id; if ($b.session.inflight) { $reasons.Add('INFLIGHT_UNRESOLVED') } }
    if ($b.auth -and @($b.auth.permitted_actions) -cnotcontains 'acpi.observe') { $reasons.Add('ACTION_NOT_AUTHORIZED:acpi.observe') }
    if ($b.entry -and [int]$b.entry.startups_used -lt 1) { $reasons.Add('ACPI_NOT_STARTED') }
    # the provisional memory minimum holds while the VM runs too: below it
    # the observation ends and the one ACPI request stays available
    $minMb = if ($b.auth) { [double]$b.auth.min_available_mib } else { [double](Get-P9SAcpiValidationLimits).provisional_min_available_mib }
    $lowHint = "available memory is below the provisional minimum ($minMb MiB): no further observation; the one ACPI request (acpi.shutdown) stays available"
    $c = Test-P9SAcpiConditions $Ctx $b $Res -MinAvailableMb $minMb
    Add-P9SAcpiReasons $reasons $c.reasons
    $target = if ($b.auth) { [string]$b.auth.target_vm } else { $null }
    if ($target -and (Get-P9SVBoxGate $Ctx).ok) { $o = Test-P9SAcpiTarget $Ctx $target 'observe' 'running' $reasons; if ($o.observed) { $Res.lines.Add("begin: $(Format-P9SVmObservation $o)") } }
    if ($reasons.Count) { Set-P9SRefused $Res @($reasons) $c.gate; if ($reasons -ccontains 'MEMORY_BELOW_PROVISIONAL_MINIMUM') { $Res.lines.Add($lowHint) }; return $Res }
    $secs = [int]$Request.Seconds
    if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: would observe $target for $secs s with a monitor check every 5 s and one VM-state query at each end"); return $Res }
    $left = $secs; $stopped = $false
    while ($left -gt 0) {
        $step = [math]::Min(5, $left)
        & $Ctx.Sleep ($step * 1000)
        $left -= $step
        $k = Test-P9SAcpiConditions $Ctx $b $Res -MinAvailableMb $minMb
        if (-not $k.ok) { $stopped = $true; $Res.outcome = 'STOPPED_AT_CHECKPOINT'; Add-P9SAcpiReasons $Res.reasons $k.reasons; $Res.lines.Add("observation stopped with $left s left ($($k.reasons -join ', '))"); if ($k.reasons -ccontains 'MEMORY_BELOW_PROVISIONAL_MINIMUM') { $Res.lines.Add($lowHint) }; break }
    }
    $vgEnd = Get-P9SVBoxGate $Ctx
    if ($vgEnd.ok) { $x = Get-P9SVmObservation $Ctx $target 'observe'; $Res.lines.Add("end: $(Format-P9SVmObservation $x)") } else { $Res.lines.Add("end: $target not read (VirtualBox $($vgEnd.text))") }
    Add-P9SAcpiEvent $b.entry 'observed' "$($secs - $left) of $secs s$(if ($stopped) { '; stopped at a checkpoint' })"
    if (-not (Save-P9SAcpiLedger $Ctx $b.ledger)) { $Res.reasons.Add('EVIDENCE_WRITE_FAILED') }
    if (-not $stopped) { $Res.outcome = 'DONE' }
    $Res
}

# ------------------------------------------------------------ the one ACPI request
function Invoke-P9SAcpiShutdown($Ctx, [hashtable]$Request, $Res, $Hold) {
    $dry = [bool]$Request.DryRun
    $lim = Get-P9SAcpiValidationLimits
    $b = Get-P9SAcpiBundle $Ctx
    $reasons = [System.Collections.Generic.List[string]]::new(); Add-P9SAcpiReasons $reasons $b.reasons
    if ($b.session) { $Res.session = $b.session.session_id; if ($b.session.inflight) { $reasons.Add('INFLIGHT_UNRESOLVED') } }
    if ($b.auth -and @($b.auth.permitted_actions) -cnotcontains 'acpi.shutdown') { $reasons.Add('ACTION_NOT_AUTHORIZED:acpi.shutdown') }
    if ($b.entry -and [int]$b.entry.startups_used -lt 1) { $reasons.Add('ACPI_NOT_STARTED') }
    if ($b.entry -and $b.auth -and [int]$b.entry.acpi_used -ge [int]$b.auth.max_acpi_requests) { $reasons.Add('ACPI_BUDGET_EXHAUSTED') }
    $c = Test-P9SAcpiConditions $Ctx $b $Res -ForShutdown
    Add-P9SAcpiReasons $reasons $c.reasons
    $target = if ($b.auth) { [string]$b.auth.target_vm } else { $null }
    $o = $null
    if ($target -and (Get-P9SVBoxGate $Ctx).ok) { $o = Test-P9SAcpiTarget $Ctx $target 'shutdown' 'running' $reasons }
    if ($reasons.Count) {
        Set-P9SRefused $Res @($reasons) $c.gate
        if (@($reasons | Where-Object { $_ -like 'SESSION_HALTED*' -or $_ -eq 'EMERGENCY_STOP_REQUESTED' -or $_ -like 'AUTHORIZATION_*' -or $_ -like 'STATE_*' -or $_ -eq 'MONITOR_NOT_RUNNING' }).Count) { $Res.lines.Add("the validation request is not available now; to shut $target down use emergency.acpi-shutdown (one request; it knows whether this validation already sent one)") }
        return $Res
    }
    $limit = if ($Request.ContainsKey('Seconds') -and $Request.Seconds) { [int]$Request.Seconds } else { [int]$lim.shutdown_wait_s }
    $c2 = Test-P9SAcpiConditions $Ctx $b $Res -ForShutdown
    $f = Test-P9SVmObservation -Observation $o -NowQpc ([long](& $Ctx.NowQpc)) -QpcFrequency $Ctx.QpcFrequency -Vm $target
    if (-not $c2.ok -or -not $f.ok) { Set-P9SRefused $Res (@('STATE_CHANGED_BEFORE_DISPATCH') + @($c2.reasons) + @($f.reasons)) $c2.gate; return $Res }
    if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: would send one ACPI power-button request to $target (VBoxManage $((Get-VBoxAcpiArgs $target) -join ' ')) and observe it every 5 s for up to $limit s; success only when it is observed off; no keyboard input, no forced power-off"); return $Res }
    # the budget is spent before the dispatch
    $b.entry.acpi_used = [int]$b.entry.acpi_used + 1; $b.entry.acpi_source = 'validation'; $b.entry.phase = 'SHUTDOWN_REQUESTING'
    $b.entry.deadline_utc = (Get-P9SUtcNow $Ctx).AddSeconds($limit).ToString('o')
    Add-P9SAcpiEvent $b.entry 'acpi-dispatching' "observed $($o.state) at $($o.observed_utc); deadline $limit s"
    $b.session.inflight = [ordered]@{ action = 'acpi.shutdown'; vm = $target; pid = $Ctx.Pid; start_ticks = $Ctx.ProcessStartTicks; utc = [DateTime]::UtcNow.ToString('o') }
    if (-not (Save-P9SAcpiState $Ctx $b -BeforeDispatch)) { Set-P9SRefused $Res @('EVIDENCE_WRITE_FAILED') $c2.gate; $Res.lines.Add("the ledger or the session could not be written: no request sent to $target (the ACPI budget counts as spent if the ledger was written)"); return $Res }
    try { Invoke-P9SDispatch $Ctx $Res 'vm.acpi' @($target) }
    catch {
        $Res.outcome = 'FAILED'; Add-P9SAcpiReasons $Res.reasons @('ACPI_REQUEST_FAILED', 'ACPI_VALIDATION_UNRESOLVED')
        $Res.lines.Add("*** the ACPI request to $target failed ($($_.Exception.Message)). ACPI_VALIDATION_UNRESOLVED: no second request, no keyboard input, no forced power-off; the operator decides outside the coordinator. ***")
        $b.entry.phase = 'ACPI_VALIDATION_UNRESOLVED'; Add-P9SAcpiEvent $b.entry 'acpi-failed' 'request not confirmed'
        $b.session.inflight = $null
        if (-not (Save-P9SAcpiState $Ctx $b)) { $Res.reasons.Add('EVIDENCE_WRITE_FAILED') }
        return $Res
    }
    $Res.dispatched = 1
    $Res.lines.Add("ACPI power-button request sent to $target (the only request of this validation)")
    $b.entry.phase = 'SHUTDOWN_REQUESTED'; Add-P9SAcpiEvent $b.entry 'acpi-sent' 'VBoxManage controlvm acpipowerbutton completed'
    $b.session.inflight = $null
    if (-not (Save-P9SAcpiState $Ctx $b)) { $Res.reasons.Add('EVIDENCE_WRITE_FAILED') }
    # the lock is released while the VM is watched, so that the emergency
    # path stays available
    $Hold.lock.Dispose(); $Hold.lock = $null
    $w = Watch-P9SAcpiTarget $Ctx $target $limit
    $Hold.lock = Enter-P9SLock $Ctx ([int]$Ctx.EmergencyLockWaitMs)
    Complete-P9SAcpiWatch $Ctx $Res $w $target $limit $(if ($Hold.lock) { $true } else { $false }) -Deadline
    $Res
}
# Observes the target every 5 s for up to $Limit s (at most
# floor($Limit / 5) + 1 queries): off, aborted, still running at the
# deadline, unreadable, or VirtualBox in doubt. Sends nothing.
function Watch-P9SAcpiTarget($Ctx, [string]$Vm, [int]$Limit) {
    $elapsed = 0; $last = $null; $n = 0
    $max = [math]::Floor($Limit / (Get-P9SVmObservationInterval)) + 1
    while ($true) {
        $vg = Get-P9SVBoxGate $Ctx
        if (-not $vg.ok) { return [pscustomobject]@{ end = 'VBOX'; elapsed = $elapsed; obs = $last; vbox = $vg; queries = $n } }
        $last = Get-P9SVmObservation $Ctx $Vm 'confirm'; $n++
        if (-not $last.observed) { return [pscustomobject]@{ end = 'UNREADABLE'; elapsed = $elapsed; obs = $last; vbox = $vg; queries = $n } }
        if ($last.state -ceq 'off') { return [pscustomobject]@{ end = 'OFF'; elapsed = $elapsed; obs = $last; vbox = $vg; queries = $n } }
        if ($last.state -ceq 'aborted') { return [pscustomobject]@{ end = 'ABORTED'; elapsed = $elapsed; obs = $last; vbox = $vg; queries = $n } }
        if ($elapsed -ge $Limit -or $n -ge $max) { return [pscustomobject]@{ end = 'DEADLINE'; elapsed = $elapsed; obs = $last; vbox = $vg; queries = $n } }
        & $Ctx.Sleep ((Get-P9SVmObservationInterval) * 1000); $elapsed += (Get-P9SVmObservationInterval)
    }
}
# Records the end of a watch in the ledger and the session (under the
# coordinator lock). -Deadline: the watch of the request itself, whose
# deadline it is; otherwise a later confirmation, judged against the
# recorded deadline.
function Complete-P9SAcpiWatch($Ctx, $Res, $W, [string]$Target, [int]$Limit, [bool]$Locked, [switch]$Deadline) {
    $phase = $null
    switch ($W.end) {
        'OFF' {
            $Res.outcome = 'DONE'
            $Res.lines.Add("$Target observed off $(if ($Deadline) { "about $($W.elapsed) s after the ACPI request (deadline $Limit s)" } else { 'by the confirmation' }): $(Format-P9SVmObservation $W.obs)")
        }
        'ABORTED' { $Res.outcome = 'OFF_ABNORMAL'; $Res.reasons.Add('VM_ABORTED'); $Res.lines.Add("$Target ended as aborted, not by an orderly shutdown"); $phase = 'OFF_ABNORMAL' }
        'DEADLINE' {
            $Res.outcome = 'TIMEOUT'; Add-P9SAcpiReasons $Res.reasons @('VM_NOT_OFF', $(if ($Deadline) { 'ACPI_VALIDATION_UNRESOLVED' }))
            $Res.lines.Add("*** $Target is still $($W.obs.state) after $($W.elapsed) s ($($W.queries) queries). $(if ($Deadline) { 'ACPI_VALIDATION_UNRESOLVED: no second request, no keyboard input, no forced power-off; the operator decides outside the coordinator; acpi.confirm-off can watch again, read only.' } else { 'Still unresolved.' }) ***")
        }
        'UNREADABLE' {
            $Res.outcome = 'FAILED'; Add-P9SAcpiReasons $Res.reasons @('VM_STATE_UNOBSERVED', 'ACPI_VALIDATION_UNRESOLVED')
            $Res.lines.Add("*** the state of $Target could not be read ($($W.obs.reason)); it is unknown, never taken for off. ACPI_VALIDATION_UNRESOLVED: no further query, no second request. ***")
        }
        'VBOX' {
            $Res.outcome = 'FAILED'; Add-P9SAcpiReasons $Res.reasons (@($W.vbox.reasons) + @('ACPI_VALIDATION_UNRESOLVED'))
            $Res.lines.Add("*** VirtualBox became $($W.vbox.text) while $Target was watched; its state is unknown. ACPI_VALIDATION_UNRESOLVED: no further query, no second request; vbox.status shows the quarantine. ***")
        }
    }
    if (-not $Locked) { $Res.reasons.Add('EVIDENCE_WRITE_FAILED'); $Res.lines.Add('the coordinator lock was not free in time: the outcome is not recorded; the ledger keeps the earlier phase (unresolved until acpi.confirm-off)'); return }
    $b = Get-P9SAcpiBundle $Ctx
    if (-not $b.entry) {
        # the session record may be gone (after acpi.finalize): the latest unresolved entry for the target
        $lg = Read-P9SAcpiLedger $Ctx
        if ($lg.ok) { $b.ledger = $lg.doc; $b.entry = @(Get-P9SAcpiUnresolved $lg.doc $Target) | Select-Object -Last 1 }
    }
    if (-not $b.entry) {
        $Res.reasons.Add('EVIDENCE_WRITE_FAILED')
        $lr = @($b.reasons | Where-Object { $_ -clike 'ACPI_LEDGER_*' })
        if ($lr.Count) { Add-P9SAcpiReasons $Res.reasons (@($lr) + @('SHUTDOWN_HISTORY_UNCERTAIN')); $Res.lines.Add("*** the ledger cannot be read ($($lr -join ', ')): the outcome is not recorded and the request history is uncertain; no further request is sent through the toolkit. The ledger is kept as it is; the operator decides outside the coordinator. ***") }
        else { $Res.lines.Add('the ledger entry was not found: the outcome is not recorded') }
        return
    }
    if ($W.end -ceq 'OFF') {
        $late = $false
        if (-not $Deadline) { $dl = ConvertTo-P9SAuthTime $b.entry.deadline_utc; $late = -not $dl -or (Get-P9SUtcNow $Ctx) -gt $dl }
        $phase = switch ([string]$b.entry.phase) {
            'SHUTDOWN_REQUESTED' { if ($late) { 'OFF_AFTER_DEADLINE' } else { 'OFF_CONFIRMED' } }
            # the dispatch was never confirmed (its coordinator ended during it)
            'SHUTDOWN_REQUESTING' { 'OFF_REQUEST_UNCONFIRMED' }
            'ACPI_VALIDATION_UNRESOLVED' { if ([int]$b.entry.acpi_used -ge 1 -and [string]$b.entry.acpi_source) { 'OFF_AFTER_DEADLINE' } else { 'OFF_WITHOUT_ACPI' } }
            default { 'OFF_WITHOUT_ACPI' }
        }
        if ($phase -ceq 'OFF_AFTER_DEADLINE' -and $Res.outcome -ceq 'DONE') { $Res.reasons.Add('SHUTDOWN_AFTER_DEADLINE'); $Res.lines.Add('the power-off was observed after the deadline: the validation records it as late') }
        if ($b.session -and $b.session.expected_vm) { $b.session.expected_vm[$Target] = 'off' }
    } elseif ($W.end -ceq 'ABORTED') { if ($b.session -and $b.session.expected_vm) { $b.session.expected_vm[$Target] = 'aborted' } }
    # a dispatch never confirmed keeps SHUTDOWN_REQUESTING (unresolved):
    # once the VM is seen off it is OFF_REQUEST_UNCONFIRMED, never late
    elseif ([string]$b.entry.phase -cne 'SHUTDOWN_REQUESTING' -and ($Deadline -or [string]$b.entry.phase -ceq 'SHUTDOWN_REQUESTED')) { $phase = 'ACPI_VALIDATION_UNRESOLVED' }
    if ($phase) { $b.entry.phase = $phase }
    Add-P9SAcpiEvent $b.entry $(if ($Deadline) { 'acpi-watch' } else { 'confirm-off' }) "$($W.end) after $($W.elapsed) s, $($W.queries) queries; phase $($b.entry.phase)"
    $ok = Save-P9SAcpiLedger $Ctx $b.ledger
    if ($b.session) { try { Save-P9SSession $Ctx $b.session } catch { $ok = $false } }
    if (-not $ok) { $Res.reasons.Add('EVIDENCE_WRITE_FAILED'); $Res.lines.Add('the outcome could not be recorded; the ledger keeps the earlier phase (unresolved until acpi.confirm-off)') }
}

# ------------------------------------------------------------ confirmation (read only)
function Invoke-P9SAcpiConfirmOff($Ctx, [hashtable]$Request, $Res, $Hold) {
    $dry = [bool]$Request.DryRun
    $lg = Read-P9SAcpiLedger $Ctx
    if (-not $lg.ok) {
        Set-P9SRefused $Res @($lg.reason, 'SHUTDOWN_HISTORY_UNCERTAIN') $null
        $Res.lines.Add("the ledger cannot be read ($($lg.detail)): there is no validation to confirm and nothing is recorded. emergency.status and emergency.wait-off still read the VM state (read only); the ledger is kept as it is for the operator.")
        return $Res
    }
    $sr = Read-P9SSession $Ctx
    $entry = $null
    if ($sr.ok -and $sr.session -and [string]$sr.session.kind -ceq 'AcpiValidation' -and $sr.session.validation) { $entry = Get-P9SAcpiEntry $lg.doc ([string]$sr.session.validation.authorization_id); $Res.session = $sr.session.session_id }
    if (-not $entry -or (Test-P9SAcpiEntryResolved $entry)) { $u = @(Get-P9SAcpiUnresolved $lg.doc ''); if ($u.Count) { $entry = $u[-1] } }
    if (-not $entry -or (Test-P9SAcpiEntryResolved $entry)) { Set-P9SRefused $Res @('ACPI_NOTHING_TO_CONFIRM') $null; $Res.lines.Add('no ACPI validation is waiting for a confirmation'); return $Res }
    $target = [string]$entry.target_vm
    # only a VM of the target table is ever watched, whatever the ledger says
    if (-not (Get-P9SAcpiValidationTarget $target)) { Set-P9SRefused $Res @('ACPI_TARGET_NOT_ALLOWED') $null; $Res.lines.Add("the unresolved validation $($entry.authorization_id) names '$target', which is not a validation target: nothing is read"); return $Res }
    $Res.vm = $target
    $vg = Get-P9SVBoxGate $Ctx
    if (-not $vg.ok) { Set-P9SRefused $Res @($vg.reasons) $null; $Res.lines.Add("VirtualBox is $($vg.text): the state of $target is not read and stays unknown"); return $Res }
    $secs = [int]$Request.Seconds
    if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: would observe $target every 5 s for up to $secs s (validation $($entry.authorization_id), phase $($entry.phase)); read only, nothing is sent"); return $Res }
    $Hold.lock.Dispose(); $Hold.lock = $null
    $w = Watch-P9SAcpiTarget $Ctx $target $secs
    $Hold.lock = Enter-P9SLock $Ctx ([int]$Ctx.EmergencyLockWaitMs)
    Complete-P9SAcpiWatch $Ctx $Res $w $target $secs $(if ($Hold.lock) { $true } else { $false })
    $Res
}

# ------------------------------------------------------------ integrity (read only)
function Invoke-P9SAcpiIntegrity($Ctx, [hashtable]$Request, $Res) {
    $dry = [bool]$Request.DryRun
    $b = Get-P9SAcpiBundle $Ctx
    $reasons = [System.Collections.Generic.List[string]]::new(); Add-P9SAcpiReasons $reasons $b.reasons
    if ($b.session) { $Res.session = $b.session.session_id; if ([string]$b.session.lifecycle -ceq 'CLOSED') { $reasons.Add('SESSION_CLOSED') }; if ($b.session.inflight) { $reasons.Add('INFLIGHT_UNRESOLVED') } }
    if ($b.auth -and @($b.auth.permitted_actions) -cnotcontains 'acpi.integrity') { $reasons.Add('ACTION_NOT_AUTHORIZED:acpi.integrity') }
    $target = if ($b.auth) { [string]$b.auth.target_vm } else { $null }
    $ref = if ($Request.Reference) { [string]$Request.Reference } else { Get-P9SAcpiReferencePath $Ctx (Get-P9SAcpiValidationTarget $target) }
    if (-not $ref -or -not (Test-Path -LiteralPath $ref -PathType Leaf)) { $reasons.Add('ACPI_REFERENCE_MISSING') }
    $vg = Get-P9SVBoxGate $Ctx; Add-P9SAcpiReasons $reasons $vg.reasons
    if ($vg.ok -and $target) { $null = Test-P9SAcpiTarget $Ctx $target 'integrity' 'off' $reasons }
    if ($reasons.Count) { Set-P9SRefused $Res @($reasons) $null; return $Res }
    if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: would read the configuration of $target once and compare it with $([IO.Path]::GetFileName($ref)) (key names only)"); return $Res }
    $cur = @(& $Ctx.ReadVmConfig $target)
    if (-not $cur.Count) { Set-P9SRefused $Res @('VM_CONFIG_UNREADABLE') $null; return $Res }
    $d = @(Compare-VmConfig -Reference (Get-Content -LiteralPath $ref) -Current $cur)
    $b.entry.integrity = [ordered]@{ utc = [DateTime]::UtcNow.ToString('o'); reference = [IO.Path]::GetFileName($ref); differing = $d.Count; keys = @($d | ForEach-Object { [string]$_.key }) }
    Add-P9SAcpiEvent $b.entry 'integrity' "$($d.Count) differing keys"
    if (-not (Save-P9SAcpiLedger $Ctx $b.ledger)) { $Res.reasons.Add('EVIDENCE_WRITE_FAILED') }
    $Res.lines.Add("$target configuration against $([IO.Path]::GetFileName($ref)): $($d.Count) differing keys")
    foreach ($x in $d) { $Res.lines.Add("  $($x.key) $($x.change)") }
    if ($d.Count) { $Res.reasons.Add("VM_CONFIG_CHANGED:$($d.Count)") }
    $Res.outcome = 'DONE'
    $Res
}

# ------------------------------------------------------------ finalize
function Get-P9SAcpiOutcome($E) {
    switch ([string]$E.phase) {
        'OPEN' { 'NOT_STARTED' }
        'START_FAILED' { 'START_FAILED' }
        'OFF_CONFIRMED' { if ([string]$E.acpi_source -ceq 'validation') { 'VALIDATED' } else { 'OFF_AFTER_EMERGENCY_ACPI' } }
        'OFF_AFTER_DEADLINE' { 'SHUTDOWN_LATE' }
        'OFF_REQUEST_UNCONFIRMED' { 'OFF_AFTER_UNCONFIRMED_REQUEST' }
        'OFF_WITHOUT_ACPI' { 'ENDED_WITHOUT_ACPI' }
        'OFF_ABNORMAL' { 'OFF_ABNORMAL' }
        default { 'ACPI_VALIDATION_UNRESOLVED' }
    }
}
function Invoke-P9SAcpiFinalize($Ctx, [hashtable]$Request, $Res) {
    $dry = [bool]$Request.DryRun
    $b = Get-P9SAcpiBundle $Ctx
    $reasons = [System.Collections.Generic.List[string]]::new(); Add-P9SAcpiReasons $reasons $b.reasons
    if ($b.session -and [string]$b.session.lifecycle -ceq 'CLOSED') { $reasons.Add('SESSION_CLOSED') }
    if ($reasons.Count) { Set-P9SRefused $Res @($reasons) $null; return $Res }
    $Res.session = $b.session.session_id
    $target = [string]$b.auth.target_vm; $Res.vm = $target
    # an entry finalized before is history: when a later emergency left its
    # session record open again, only the session record is closed
    if ($b.entry.finalized_utc) {
        if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: validation $($b.entry.authorization_id) is finalized already; would close the session record only"); return $Res }
        $b.session.lifecycle = 'CLOSED'; $b.session.inflight = $null
        try { Save-P9SSession $Ctx $b.session } catch { $Res.reasons.Add('EVIDENCE_WRITE_FAILED') }
        $Res.outcome = 'DONE'
        $Res.lines.Add("ACPI validation $($b.entry.authorization_id) was finalized before (outcome $($b.entry.outcome)): its entry is kept as it is; the session record is closed again")
        return $Res
    }
    $note = $null
    if ($b.session.inflight) {
        $note = "in-flight $($b.session.inflight.action) of an ended coordinator discarded; its effect is unknown"
        # an ACPI dispatch never confirmed keeps SHUTDOWN_REQUESTING
        if ([string]$b.entry.phase -ceq 'STARTING') { $b.entry.phase = 'START_UNCERTAIN' }
    }
    $obs = if ((Get-P9SVBoxGate $Ctx).ok) { Get-P9SVmObservation $Ctx $target 'finalize' } else { $null }
    $outcome = Get-P9SAcpiOutcome $b.entry
    if ($dry) { $Res.outcome = 'DRYRUN'; $Res.lines.Add("dry run: would close the validation with outcome $outcome (phase $($b.entry.phase))"); return $Res }
    $b.entry.outcome = $outcome; $b.entry.finalized_utc = [DateTime]::UtcNow.ToString('o')
    if ($b.session.halt) { $b.entry.halt = [string]$b.session.halt.status }
    Add-P9SAcpiEvent $b.entry 'finalized' "$outcome; final observation $(if ($obs) { $obs.state } else { 'not made (VirtualBox in doubt)' })$(if ($note) { "; $note" })"
    if (-not (Save-P9SAcpiLedger $Ctx $b.ledger)) { Set-P9SRefused $Res @('EVIDENCE_WRITE_FAILED') $null; $Res.lines.Add('the ledger could not be written; the session stays open'); return $Res }
    $b.session.lifecycle = 'CLOSED'; $b.session.inflight = $null
    try { Save-P9SSession $Ctx $b.session } catch { $Res.reasons.Add('EVIDENCE_WRITE_FAILED') }
    $Res.outcome = 'DONE'
    $Res.lines.Add("ACPI validation $($b.entry.authorization_id) closed: outcome $outcome; starts $($b.entry.startups_used) of 1, ACPI requests $($b.entry.acpi_used) of 1$(if ($b.entry.integrity) { "; configuration $($b.entry.integrity.differing) differing keys" } else { '; configuration not compared' }); final state $(if ($obs) { Format-P9SVmObservation $obs } else { 'not read' })$(if ($note) { "; $note" })")
    if (-not (Test-P9SAcpiEntryResolved $b.entry)) {
        Add-P9SAcpiReasons $Res.reasons @('ACPI_VALIDATION_UNRESOLVED')
        $Res.lines.Add("*** UNRESOLVED: no new ACPI validation and no test session can open until acpi.confirm-off observes $target off. ***")
    }
    $Res
}
