"""Exact Gallery CVM deployment, pinned guest proof and failure deallocation."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

from hashbox.build.remote import RemoteSSH
from hashbox.operation import state, timing
from hashbox.project.config import AzureProfile, load_azure_profile
from .cli import AzureCLI, power_codes
from .errors import DemoError, _log, _require
from .resources import _deployment, _deployment_parameters_match, _group_readback


_CVM_REDACTED_PARAMETERS = frozenset({"sshPublicKey", "customData"})


def _guest_host_key(azure: AzureCLI, group: str, vm: str, ip: str, output: Path) -> None:
    expected = None
    latest_log = ""
    for attempt in range(30):
        try:
            log = azure.call("vm", "boot-diagnostics", "get-boot-log", "--resource-group", group,
                             "--name", vm, timeout=90)
            latest_log = log
            match = re.findall(r"ssh-ed25519 [A-Za-z0-9+/=]+", log)
            if len(set(match)) == 1:
                expected = match[0]
                break
        except Exception:
            pass
        time.sleep(20)
    if latest_log:
        serial_path = output.with_name(f"{vm}.serial.log")
        serial_path.write_text(latest_log, encoding="utf-8")
        serial_path.chmod(0o600)
    _require(expected is not None, "CVM serial log did not publish one SSH host key")
    for attempt in range(30):
        with timing.operation("ssh", "host-key-scan"):
            result = subprocess.run(["ssh-keyscan", "-T", "10", "-t", "ed25519", ip],
                                    capture_output=True, text=True, timeout=15)
        lines = [line for line in result.stdout.splitlines() if line and not line.startswith("#")]
        keys = {" ".join(line.split()[1:3]) for line in lines if len(line.split()) >= 3}
        if expected in keys:
            output.write_text(f"{ip} {expected}\n", encoding="ascii")
            output.chmod(0o600)
            return
        if keys:
            raise DemoError("CVM SSH host key differs from Azure serial readback")
        time.sleep(20)
    raise DemoError("CVM SSH host key was not reachable")


GUEST_PROOF_SCRIPT = """\
import glob, hashlib, json, pathlib, struct, sys, uuid

expected = sys.argv[1].lower()
secure = glob.glob('/sys/firmware/efi/efivars/SecureBoot-*')
db = glob.glob('/sys/firmware/efi/efivars/db-*')
assert len(secure) == 1 and len(db) == 1, 'UEFI SecureBoot or db variable missing'
secure_bytes = pathlib.Path(secure[0]).read_bytes()
assert len(secure_bytes) >= 5 and secure_bytes[4] == 1, 'Secure Boot disabled'
raw_db = pathlib.Path(db[0]).read_bytes()
assert len(raw_db) >= 32, 'UEFI db is too short'
payload = raw_db[4:]
x509_type = uuid.UUID('a5c059a1-94e4-4aa7-87b5-ab155c2bf072')
found = []
offset = 0
while offset < len(payload):
    assert len(payload) - offset >= 28, 'truncated EFI_SIGNATURE_LIST'
    signature_type = uuid.UUID(bytes_le=payload[offset:offset+16])
    list_size, header_size, signature_size = struct.unpack_from('<III', payload, offset+16)
    assert list_size >= 28 + header_size and signature_size > 16, 'invalid EFI_SIGNATURE_LIST sizes'
    end = offset + list_size
    assert end <= len(payload), 'EFI_SIGNATURE_LIST exceeds db'
    entries = list_size - 28 - header_size
    assert entries % signature_size == 0, 'EFI_SIGNATURE_LIST entries are misaligned'
    start = offset + 28 + header_size
    for position in range(start, end, signature_size):
        if signature_type == x509_type:
            certificate = payload[position+16:position+signature_size]
            found.append(hashlib.sha256(certificate).hexdigest())
    offset = end
assert expected in found, 'expected X.509 DER SHA-256 absent from UEFI db'
tpm = pathlib.Path('/sys/class/tpm/tpm0')
assert tpm.exists() and pathlib.Path('/dev/tpm0').exists(), 'guest TPM device absent'
version_file = tpm / 'tpm_version_major'
tpm_major = version_file.read_text().strip() if version_file.exists() else None
assert tpm_major is None or tpm_major == '2', 'guest TPM version differs from 2.0'
print(json.dumps({'secure_boot_enabled': True, 'uefi_db_certificate_sha256': expected,
                  'uefi_db_payload_sha256': hashlib.sha256(payload).hexdigest(),
                  'x509_entry_count': len(found), 'tpm_device': '/dev/tpm0',
                  'tpm_version_major': tpm_major}, sort_keys=True))
"""

ATTESTOR_READY_SCRIPT = """\
import http.client
connection = http.client.HTTPConnection('127.0.0.1', 18001, timeout=5)
connection.request('HEAD', '/tee-report')
assert connection.getresponse().status == 204, 'Attestor readiness response differs from 204'
connection.close()
"""

ATTESTOR_GUEST_PROOF_SCRIPT = """\
import glob, hashlib, http.client, json, pathlib, subprocess, sys

run_id, expected_json = sys.argv[1:]
expected = json.loads(expected_json)
assert pathlib.Path('/var/lib/hashbox/run-id').read_text().strip() == run_id, 'guest run identity differs'
metadata = json.loads(pathlib.Path('/etc/hashbox/attestor.oci.json').read_text())
assert metadata == expected, 'embedded Attestor OCI metadata differs from builder readback'
digest = hashlib.sha256()
with pathlib.Path('/etc/hashbox/attestor.oci.tar').open('rb') as archive:
    for block in iter(lambda: archive.read(1024 * 1024), b''):
        digest.update(block)
assert digest.hexdigest() == expected['archive_sha256'], 'embedded Attestor OCI archive differs'
container_id = 'attestor-' + run_id
active = []
for root in glob.glob('/dev/shm/hashbox-attestor-' + run_id + '-*/work/runtime-state'):
    observed = subprocess.run(['/run/current-system/profile/bin/crun',
                               '--cgroup-manager=disabled', '--root', root,
                               'state', container_id], capture_output=True, text=True, timeout=10)
    if observed.returncode:
        continue
    container = json.loads(observed.stdout)
    if container.get('id') != container_id or container.get('status') != 'running':
        continue
    config = json.loads((pathlib.Path(root).parent / 'bundle/config.json').read_text())
    annotations = config.get('annotations') or {}
    assert annotations.get('org.hashbox.run') == run_id, 'running container run ID differs'
    assert annotations.get('org.opencontainers.image.digest') == expected['manifest_digest'], 'running container OCI digest differs'
    active.append({'container_id': container_id, 'pid': container.get('pid')})
assert len(active) == 1, 'expected one running Attestor OCI container'
connection = http.client.HTTPConnection('127.0.0.1', 18001, timeout=5)
connection.request('HEAD', '/tee-report')
assert connection.getresponse().status == 204, 'Attestor readiness response differs from 204'
connection.close()
print(json.dumps({'run_id': run_id, 'archive_sha256': digest.hexdigest(),
                  'manifest_digest': metadata['manifest_digest'],
                  'source_commit': metadata['commit'], 'container': active[0],
                  'readiness_http_status': 204,
                  'guest_boot_id': pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()},
                 sort_keys=True))
"""


def _cvm_parameters(profile: AzureProfile, record: dict, vm: str) -> dict:
    tags = {"hashbox_demo_run": record["run_id"], "hashbox_demo_role": "cvm",
            "hashbox_demo_instance": vm}
    cloud_config = (
        "#cloud-config\n"
        "write_files:\n"
        "  - path: /var/lib/hashbox/run-id\n"
        "    permissions: '0644'\n"
        f"    content: '{record['run_id']}'\n"
        "runcmd:\n"
        "  - [sh, -c, 'cat /etc/ssh/ssh_host_ed25519_key.pub > /dev/ttyS0']\n"
    )
    custom_data = base64.b64encode(cloud_config.encode()).decode()
    return {
        "vmName": vm, "location": record["location"], "vmSize": profile.cvm_size,
        "imageVersionId": record["resources"]["gallery_version_id"],
        "sshPublicKey": profile.ssh_public_key, "sshSourceCidr": profile.ssh_source_cidr,
        "customData": custom_data, "resourceTags": tags,
    }


def _deploy_cvm(root: Path, profile: AzureProfile, azure: AzureCLI, record: dict,
                vm_name: str | None = None, deployment_label: str = "cvm") -> None:
    attestor_image = record["artifacts"].get("attestor_oci")
    _require(isinstance(attestor_image, dict) and
             re.fullmatch(r"[0-9a-f]{64}", attestor_image.get("archive_sha256", "")) is not None and
             re.fullmatch(r"sha256:[0-9a-f]{64}", attestor_image.get("manifest_digest", "")) is not None and
             re.fullmatch(r"[0-9a-f]{64}", record["artifacts"].get("attestor_service_source_sha256", "")) is not None,
             "CVM deployment requires the managed service source and a builder-verified Attestor OCI image")
    group = record["groups"]["cvm"]["name"]
    vm = vm_name or record["resources"].get("cvm_name") or f"hbx-demo-{record['run_id'][:8]}"
    if vm_name is None:
        record["resources"]["cvm_name"] = vm
    instance = record.setdefault("instances", {}).setdefault(vm, {"name": vm})
    instance["deployment_ssh_source_cidr"] = profile.ssh_source_cidr
    if vm_name is not None:
        record["pending_instance_name"] = vm
    _log("Deploying one Secure Boot Confidential VM from the exact Gallery version...")
    instance["status"] = "deployment-submitted"
    state.save(root, record)
    response = _deployment(root, azure, record, "cvm", deployment_label,
                           "infra/providers/azure/deployment/cvm.arm.json",
                           _cvm_parameters(profile, record, vm),
                           pre_phases={"complete" if vm_name is not None else "cvm-group-created"},
                           timeout=3600, redacted_parameters=_CVM_REDACTED_PARAMETERS)
    _finish_cvm_deployment(root, profile, azure, record, vm, instance, response)


def _resume_cvm(root: Path, profile: AzureProfile, azure: AzureCLI, record: dict) -> None:
    """Read back the submitted CVM deployment and rerun guest verification."""
    _group_readback(azure, record, "cvm")
    primary = record["resources"]["cvm_name"]
    pending = record.get("pending_instance_name")
    if pending is None:
        unfinished = [name for name, item in (record.get("instances") or {}).items()
                      if name != primary and item.get("status") != "verified" and
                      re.fullmatch(r"cvm-[0-9a-f]{8}", item.get("deployment_label", ""))]
        _require(len(unfinished) <= 1, "additional CVM recovery target is ambiguous")
        pending = unfinished[0] if unfinished else None
    vm = pending or primary
    instance = record.setdefault("instances", {}).setdefault(vm, {"name": vm})
    label = instance.get("deployment_label", "cvm") if pending else "cvm"
    _require(label == "cvm" if pending is None else
             re.fullmatch(r"cvm-[0-9a-f]{8}", label) is not None,
             "saved CVM deployment label is invalid")
    if re.fullmatch(r"cvm-[0-9a-f]{8}-submitted", record["phase"]):
        _require(pending is not None and record["phase"] == label + "-submitted",
                 "submitted additional CVM deployment identity differs")
    path = state.run_path(root, record["run_id"]) / f"{label}.parameters.json"
    _require(path.is_file() and not path.is_symlink(), "saved CVM deployment request is missing")
    saved = json.loads(path.read_text(encoding="utf-8"))["parameters"]
    saved_cidr = saved["sshSourceCidr"]["value"]
    network = ipaddress.ip_network(saved_cidr, strict=True)
    _require(network.version == 4 and network.prefixlen == 32,
             "saved CVM SSH source is not an IPv4 /32")
    deployment_profile = replace(profile, ssh_source_cidr=saved_cidr)
    expected = _cvm_parameters(deployment_profile, record, vm)
    _require(saved == {key: {"value": value} for key, value in expected.items()},
             "saved CVM deployment parameters differ")
    response = azure.json("deployment", "group", "show", "--resource-group",
                          record["groups"]["cvm"]["name"], "--name",
                          f"hbx-{label}-{record['run_id']}", timeout=120)
    properties = response.get("properties") or {}
    _require(_deployment_parameters_match(properties.get("parameters"), saved,
                                          redacted=_CVM_REDACTED_PARAMETERS) and
             properties.get("provisioningState") == "Succeeded",
             "CVM deployment is not yet succeeded; inspect before resuming")
    if pending is not None:
        record["pending_instance_name"] = vm
    instance["deployment_ssh_source_cidr"] = saved_cidr
    # Deployment identity uses the saved CIDR; recovery uses the current operator CIDR.
    _finish_cvm_deployment(root, profile, azure, record, vm, instance, response)


def _cvm_ssh_cidr(azure: AzureCLI, record: dict, vm: str) -> str:
    """Read one exact owned CVM NSG and its expected rules."""
    group = record["groups"]["cvm"]
    name = vm + "-nsg"
    expected_id = group["id"] + "/providers/Microsoft.Network/networkSecurityGroups/" + name
    observed = azure.json("network", "nsg", "show", "--resource-group", group["name"],
                          "--name", name, timeout=120)
    tags = observed.get("tags") or {}
    _require(observed.get("id", "").casefold() == expected_id.casefold() and
             tags.get("hashbox_demo_run") == record["run_id"] and
             tags.get("hashbox_demo_role") == "cvm" and
             tags.get("hashbox_demo_instance") == vm,
             "CVM SSH NSG identity or ownership differs")
    rules = observed.get("securityRules") or []
    by_name = {item.get("name"): item for item in rules}
    _require(len(rules) == 2 and set(by_name) == {"AllowOperatorSSH", "DenyInternetOutbound"},
             "CVM NSG has unexpected security rules")
    ssh = by_name["AllowOperatorSSH"]
    expected_ssh = {"priority": 100, "access": "Allow", "direction": "Inbound",
                    "protocol": "Tcp", "sourcePortRange": "*", "destinationPortRange": "22",
                    "destinationAddressPrefix": "*"}
    expected_deny = {"priority": 4096, "access": "Deny", "direction": "Outbound",
                     "protocol": "*", "sourcePortRange": "*", "destinationPortRange": "*",
                     "sourceAddressPrefix": "*", "destinationAddressPrefix": "Internet"}
    _require(all(ssh.get(key) == value for key, value in expected_ssh.items()) and
             all(by_name["DenyInternetOutbound"].get(key) == value
                 for key, value in expected_deny.items()),
             "CVM NSG rule properties differ from the saved security policy")
    return ssh.get("sourceAddressPrefix", "")


def _refresh_cvm_ssh_rule(root: Path, profile: AzureProfile, azure: AzureCLI,
                          record: dict, vm: str) -> None:
    """Reconcile only the exact owned instance's SSH ingress after a CIDR change."""
    group = record["groups"]["cvm"]
    name = vm + "-nsg"
    expected_id = group["id"] + "/providers/Microsoft.Network/networkSecurityGroups/" + name

    instance = record["instances"][vm]
    current = _cvm_ssh_cidr(azure, record, vm)
    pending = instance.get("ssh_rule_update") or {}
    if pending.get("status") == "submitted":
        _require(current == pending.get("to"),
                 "submitted CVM SSH update is unconfirmed; inspect status and cleanup")
        instance["ssh_rule_update"] = {**pending, "status": "verified"}
        instance["ssh_source_cidr"] = current
        state.save(root, record)
    saved = instance.get("ssh_source_cidr") or instance.get("deployment_ssh_source_cidr")
    _require(current == saved, "CVM SSH ingress changed outside this run")
    if current == profile.ssh_source_cidr:
        return
    instance["ssh_rule_update"] = {"status": "submitted", "from": current,
                                   "to": profile.ssh_source_cidr, "nsg_id": expected_id}
    state.save(root, record)
    updated = azure.json("network", "nsg", "rule", "update", "--resource-group",
                         group["name"], "--nsg-name", name, "--name", "AllowOperatorSSH",
                         "--source-address-prefixes", profile.ssh_source_cidr, timeout=180)
    _require(updated.get("sourceAddressPrefix") == profile.ssh_source_cidr and
             updated.get("provisioningState") == "Succeeded",
             "CVM SSH ingress update was not confirmed")
    _require(_cvm_ssh_cidr(azure, record, vm) == profile.ssh_source_cidr,
             "CVM SSH ingress update readback differs")
    instance["ssh_rule_update"]["status"] = "verified"
    record["instances"][vm]["ssh_source_cidr"] = profile.ssh_source_cidr
    state.save(root, record)


def _finish_cvm_deployment(root: Path, profile: AzureProfile, azure: AzureCLI,
                           record: dict, vm: str, instance: dict, response: dict) -> None:
    incoming_phase = record["phase"]
    group = record["groups"]["cvm"]["name"]
    outputs = response["properties"].get("outputs") or {}
    vm_id = outputs.get("vmId", {}).get("value")
    ip = outputs.get("publicIpAddress", {}).get("value")
    _require(isinstance(vm_id, str) and vm_id.lower().endswith(f"/virtualmachines/{vm.lower()}"), "CVM ID differs")
    _require(vm_id.casefold() ==
             (record["groups"]["cvm"]["id"] + "/providers/Microsoft.Compute/virtualMachines/" + vm).casefold(),
             "CVM ID is outside the exact owned group")
    ipaddress.ip_address(ip)
    observed = azure.json("vm", "show", "--resource-group", group, "--name", vm)
    _require(observed.get("id", "").casefold() == vm_id.casefold() and
             (observed.get("tags") or {}).get("hashbox_demo_run") == record["run_id"] and
             (observed.get("tags") or {}).get("hashbox_demo_role") == "cvm" and
             (observed.get("tags") or {}).get("hashbox_demo_instance") == vm and
             (observed.get("hardwareProfile") or {}).get("vmSize") == profile.cvm_size,
             "CVM readback ID, ownership or size differs")
    security = observed.get("securityProfile") or {}
    uefi = security.get("uefiSettings") or {}
    _require(security.get("securityType") == "ConfidentialVM" and
             uefi.get("secureBootEnabled") is True and uefi.get("vTpmEnabled") is True,
             "CVM Secure Boot or vTPM readback differs")
    image_id = ((observed.get("storageProfile") or {}).get("imageReference") or {}).get("id", "")
    _require(image_id.casefold() == record["resources"]["gallery_version_id"].casefold(),
             "CVM did not use the exact Gallery version")
    os_disk = ((observed.get("storageProfile") or {}).get("osDisk") or {})
    encryption = ((os_disk.get("managedDisk") or {}).get("securityProfile") or {}).get("securityEncryptionType")
    _require(encryption == "VMGuestStateOnly", "CVM disk encryption mode differs")
    pip_id = outputs.get("publicIpId", {}).get("value")
    _require(isinstance(pip_id, str) and pip_id.casefold().startswith(record["groups"]["cvm"]["id"].casefold() + "/"),
             "CVM public IP ID differs")
    pip = azure.json("network", "public-ip", "show", "--ids", pip_id, timeout=120)
    _require(pip.get("id", "").casefold() == pip_id.casefold() and
             pip.get("ipAddress") == ip and
             (pip.get("tags") or {}).get("hashbox_demo_run") == record["run_id"] and
             (pip.get("tags") or {}).get("hashbox_demo_role") == "cvm" and
             (pip.get("tags") or {}).get("hashbox_demo_instance") == vm,
             "CVM public IP address or ownership differs")
    azure_readback = {
        "checked_at": state.utc_now(), "vm_id": vm_id, "public_ip_id": pip_id,
        "public_ip": ip, "gallery_version_id": image_id,
        "security_type": security["securityType"], "secure_boot_enabled": True,
        "vtpm_enabled": True, "security_encryption_type": encryption,
        "vm_size": profile.cvm_size,
        "commands": ["az deployment group create", "az vm show", "az network public-ip show"],
    }
    instance.update(status="azure-verified", vm_id=vm_id, public_ip=ip,
                    public_ip_id=pip_id, azure_readback=azure_readback)
    if vm == record["resources"].get("cvm_name"):
        record["resources"].update(cvm_id=vm_id, cvm_public_ip=ip)
        record["cvm_azure_readback"] = azure_readback
    if incoming_phase != "cvm-start-submitted":
        state.advance(root, record, "cvm-created")
    view = azure.json("vm", "get-instance-view", "--resource-group", group, "--name", vm, timeout=90)
    if "PowerState/deallocated" in power_codes(view):
        failure_record = record if vm == record["resources"].get("cvm_name") else instance
        failure_key = "cvm_failure_deallocation" if failure_record is record else "failure_deallocation"
        if failure_record.get(failure_key) == "submitted":
            failure_record[failure_key] = "verified"
            state.save(root, record)
        _require(incoming_phase != "cvm-start-submitted",
                 "submitted CVM start is unconfirmed; inspect status and cleanup")
        state.advance(root, record, "cvm-start-submitted")
        azure.call("vm", "start", "--resource-group", group, "--name", vm,
                   "--no-wait", timeout=120)
    for attempt in range(30):
        view = azure.json("vm", "get-instance-view", "--resource-group", group, "--name", vm, timeout=90)
        codes = power_codes(view)
        if "PowerState/running" in codes:
            break
        time.sleep(20)
    else:
        raise DemoError("CVM did not reach running power state")
    if record["phase"] == "cvm-start-submitted":
        state.advance(root, record, "cvm-created")
    azure_readback["power_state"] = "PowerState/running"
    azure_readback["power_checked_at"] = state.utc_now()
    state.save(root, record)
    _refresh_cvm_ssh_rule(root, profile, azure, record, vm)
    known_hosts = state.run_path(root, record["run_id"]) / f"{vm}.known_hosts"
    _guest_host_key(azure, group, vm, ip, known_hosts)
    guest = RemoteSSH(ip, profile.ssh_private_key, known_hosts, user="hashbox")
    proof_path = state.run_path(root, record["run_id"]) / f"{vm}.guest-check.py"
    proof_path.write_text(GUEST_PROOF_SCRIPT, encoding="utf-8")
    proof_path.chmod(0o600)
    expected_cert_sha = record["artifacts"]["uefi_db_certificate_sha256"]
    last_error = None
    for attempt in range(20):
        try:
            proof = guest.run(["python3", "-c", GUEST_PROOF_SCRIPT, expected_cert_sha], timeout=45)
            observation = json.loads(proof)
            _require(observation.get("secure_boot_enabled") is True and
                     observation.get("uefi_db_certificate_sha256") == expected_cert_sha and
                     observation.get("tpm_device") == "/dev/tpm0",
                     "CVM guest proof values differ")
            break
        except Exception as error:
            last_error = error
            if attempt == 19:
                raise DemoError(f"CVM guest SSH or UEFI/TPM readback failed: {str(last_error)[:500]}") from error
            time.sleep(20)
    guest_readback = {
        "checked_at": state.utc_now(), "observation": observation,
        "proof_script_sha256": hashlib.sha256(proof_path.read_bytes()).hexdigest(),
        "commands": ["az vm boot-diagnostics get-boot-log", "ssh-keyscan -t ed25519",
                     f"ssh hashbox@{ip} python3 -c <cvm-guest-check.py> {expected_cert_sha}"],
    }
    instance.update(status="secure-boot-verified", guest_readback=guest_readback)
    if vm == record["resources"].get("cvm_name"):
        record["cvm_guest_readback"] = guest_readback
    state.advance(root, record, "guest-secure-boot-verified")

    _check_attestor(root, record, vm, guest, observation, complete_deployment=True)


def _check_attestor(root: Path, record: dict, vm: str, guest: RemoteSSH,
                    secure_boot_observation: dict | None = None, *,
                    complete_deployment: bool = False) -> dict:
    """Wait for one managed collector and bind its live OCI bytes to this run."""
    attestor_image = record["artifacts"]["attestor_oci"]
    _log("Waiting for the managed Attestor OCI service in the CVM...")
    last_error = None
    for attempt in range(30):
        try:
            guest.run(["python3", "-c", ATTESTOR_READY_SCRIPT], timeout=30)
            break
        except Exception as error:
            last_error = error
            if attempt == 29:
                raise DemoError(f"Attestor did not become ready: {str(last_error)[:500]}") from error
            time.sleep(10)
    output = guest.run(["python3", "-c", ATTESTOR_GUEST_PROOF_SCRIPT, record["run_id"],
                        json.dumps(attestor_image, sort_keys=True)], timeout=300)
    attestor_observation = json.loads(output)
    _require(attestor_observation.get("archive_sha256") == attestor_image["archive_sha256"] and
             attestor_observation.get("manifest_digest") == attestor_image["manifest_digest"] and
             attestor_observation.get("readiness_http_status") == 204,
             "Attestor guest OCI digest or readiness differs")
    attestor_readback = {
        "checked_at": state.utc_now(), "observation": attestor_observation,
        "proof_script_sha256": hashlib.sha256(ATTESTOR_GUEST_PROOF_SCRIPT.encode()).hexdigest(),
        "commands": ["ssh hashbox@<pinned CVM> python3 -c <ATTESTOR_GUEST_PROOF_SCRIPT>",
                     "crun state", "HEAD http://127.0.0.1:18001/tee-report"],
    }
    if secure_boot_observation is not None:
        attestor_readback["secure_boot_observation"] = secure_boot_observation
    instance = record["instances"][vm]
    instance.setdefault("attestor_guest_checks", []).append(attestor_readback)
    instance.update(status="verified", attestor_guest_readback=attestor_readback)
    if vm == record["resources"].get("cvm_name"):
        record["attestor_guest_readback"] = attestor_readback
    if complete_deployment:
        if record.get("pending_instance_name") == vm:
            record.pop("pending_instance_name")
        state.advance(root, record, "complete")
    else:
        state.save(root, record)
    return attestor_readback


@contextmanager
def checked_attestor_guest(root: Path, run_id: str, vm_name: str | None = None):
    """Hold the run lock while yielding its checked VM, pinned SSH and readback.

    The deployment and collector checks are shared by status and measurements
    export. Callers finish any collection before releasing this context.
    """
    with state.locked(root, run_id):
        record = state.load(root, run_id)
        _require(record["phase"] == "complete", "Attestor status needs a completed run")
        _require(isinstance(record["artifacts"].get("attestor_oci"), dict),
                 "this run has no embedded Attestor OCI identity")
        name = state.validate_instance_name(vm_name or record["resources"]["cvm_name"])
        instance = (record.get("instances") or {}).get(name) or {}
        expected_id = (record["groups"]["cvm"]["id"] +
                       "/providers/Microsoft.Compute/virtualMachines/" + name)
        _require(instance.get("vm_id", "").casefold() == expected_id.casefold() and
                 instance.get("status") == "verified" and
                 isinstance(instance.get("attestor_guest_readback"), dict),
                 "instance has no completed managed Attestor proof")
        profile = load_azure_profile(record["profile"], root)
        _require(profile.subscription_id.casefold() == record["subscription_id"].casefold() and
                 profile.cvm_size == record["resources"].get("cvm_size"),
                 "profile subscription or CVM size differs from the saved run")
        azure = AzureCLI(record["subscription_id"])
        account = azure.json("account", "show", timeout=60)
        _require(account.get("id", "").casefold() == record["subscription_id"].casefold(),
                 "Azure CLI subscription differs from the saved run")
        _group_readback(azure, record, "cvm")
        observed = azure.json("vm", "show", "--ids", expected_id, timeout=120)
        security = observed.get("securityProfile") or {}
        uefi = security.get("uefiSettings") or {}
        disk = ((observed.get("storageProfile") or {}).get("osDisk") or {})
        encryption = ((disk.get("managedDisk") or {}).get("securityProfile") or {}).get("securityEncryptionType")
        image_id = ((observed.get("storageProfile") or {}).get("imageReference") or {}).get("id", "")
        tags = observed.get("tags") or {}
        _require(observed.get("id", "").casefold() == expected_id.casefold() and
                 tags.get("hashbox_demo_run") == run_id and
                 tags.get("hashbox_demo_role") == "cvm" and
                 tags.get("hashbox_demo_instance") == name and
                 (observed.get("hardwareProfile") or {}).get("vmSize") == profile.cvm_size and
                 image_id.casefold() == record["resources"]["gallery_version_id"].casefold() and
                 security.get("securityType") == "ConfidentialVM" and
                 uefi.get("secureBootEnabled") is True and uefi.get("vTpmEnabled") is True and
                 encryption == "VMGuestStateOnly", "live CVM identity or security profile differs")
        view = azure.json("vm", "get-instance-view", "--resource-group",
                          record["groups"]["cvm"]["name"], "--name", name, timeout=90)
        _require("PowerState/running" in power_codes(view), "CVM is not running")
        ip = instance["public_ip"]
        pip = azure.json("network", "public-ip", "show", "--ids", instance["public_ip_id"], timeout=120)
        _require(pip.get("id", "").casefold() == instance["public_ip_id"].casefold() and
                 pip.get("ipAddress") == ip and
                 (pip.get("tags") or {}).get("hashbox_demo_run") == run_id,
                 "CVM public IP identity or address differs")
        known_hosts = state.run_path(root, run_id) / f"{name}.known_hosts"
        guest = RemoteSSH(ip, profile.ssh_private_key, known_hosts, user="hashbox")
        expected_cert = record["artifacts"]["uefi_db_certificate_sha256"]
        secure = json.loads(guest.run(["python3", "-c", GUEST_PROOF_SCRIPT, expected_cert], timeout=60))
        _require(secure.get("secure_boot_enabled") is True and
                 secure.get("uefi_db_certificate_sha256") == expected_cert and
                 secure.get("tpm_device") == "/dev/tpm0", "fresh guest Secure Boot proof differs")
        readback = _check_attestor(root, record, name, guest, secure)
        yield record, name, guest, readback


def attestor_status(root: Path, run_id: str, vm_name: str | None = None) -> dict:
    """Recheck the managed collector and save that boot's identity."""
    with checked_attestor_guest(root, run_id, vm_name) as (_, _, _, readback):
        return readback


def _deallocate_failed_cvm(root: Path, azure: AzureCLI, record: dict,
                           vm_name: str | None = None) -> None:
    """Stop only the exact owned CVM if boot or guest verification fails."""
    group = record["groups"]["cvm"]["name"]
    if not azure.group_exists(group):
        return
    _group_readback(azure, record, "cvm")
    name = vm_name or record["resources"].get("cvm_name") or f"hbx-demo-{record['run_id'][:8]}"
    result = record.setdefault("instances", {}).setdefault(name, {"name": name}) if vm_name else record
    result_field = "failure_deallocation" if vm_name else "cvm_failure_deallocation"
    listed = azure.json("vm", "list", "--resource-group", group, timeout=120)
    found = [vm for vm in listed if vm.get("name") == name]
    _require(len(found) <= 1, "CVM group contains ambiguous matching VMs")
    if not found:
        return
    vm = found[0]
    _require(vm.get("id", "").casefold() ==
             (record["groups"]["cvm"]["id"] + "/providers/Microsoft.Compute/virtualMachines/" + name).casefold() and
             (vm.get("tags") or {}).get("hashbox_demo_run") == record["run_id"] and
             (vm.get("tags") or {}).get("hashbox_demo_role") == "cvm" and
             (vm.get("tags") or {}).get("hashbox_demo_instance", name) == name,
             "CVM ownership differs; refusing deallocation")
    view = azure.json("vm", "get-instance-view", "--resource-group", group, "--name", name, timeout=120)
    if "PowerState/deallocated" in power_codes(view):
        result[result_field] = "verified"
        state.save(root, record)
        return
    _require(record["phase"] != "cvm-start-submitted" or
             "PowerState/running" in power_codes(view),
             "CVM start is unconfirmed and VM is not running; inspect status and cleanup")
    _require(result.get(result_field) != "submitted",
             "prior failed-CVM deallocation is unconfirmed; inspect status and cleanup")
    result[result_field] = "submitted"
    state.save(root, record)
    azure.call("vm", "deallocate", "--resource-group", group, "--name", name,
               "--no-wait", timeout=120)
    for _ in range(30):
        view = azure.json("vm", "get-instance-view", "--resource-group", group,
                          "--name", name, timeout=90)
        if "PowerState/deallocated" in power_codes(view):
            result[result_field] = "verified"
            state.save(root, record)
            return
        time.sleep(20)
    raise DemoError("failed CVM deallocation was submitted but not verified")
