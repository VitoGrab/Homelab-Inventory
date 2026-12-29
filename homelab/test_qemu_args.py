"""Regression tests for sanitized QEMU extra-argument resource detection."""
import unittest
from qemu_args import classify_qemu_args
import proxmox_power as pve


class QemuArgsTests(unittest.TestCase):
    def resources(self, raw):
        return pve.hardware_resources({"args": classify_qemu_args(raw)}, "pve-a", "lab",
                                      {}, {"0000:01:00.0": "4"}, {"1-2": "1234:abcd"})

    def test_dummy_virtual_sound_is_not_passthrough(self):
        args = '-audiodev none,id=audio1 -device intel-hda -device hda-duplex,audiodev=audio1'
        self.assertEqual(self.resources(args), ([], []))
        self.assertEqual(self.resources('-audio none -device ich9-intel-hda -device hda-output'), ([], []))

    def test_virtual_machine_and_arm_firmware_options(self):
        args = '-machine virt -cpu cortex-a72 -drive if=pflash,readonly=on,file=/usr/share/qemu/firmware.fd -device qemu-xhci'
        self.assertEqual(self.resources(args), ([], []))
        self.assertEqual(self.resources(''), ([], []))

    def test_observed_virtual_watchdog_cpu_disk_identity_and_tcp_display(self):
        for raw in ('-device i6300esb,id=watchdog0 -watchdog-action reset',
                    '-set device.scsi0.vendor=Example -set device.scsi0.product="Virtual Disk"',
                    '-cpu host,+vmx', '-cpu cortex-a76', '-vnc 0.0.0.0:77'):
            with self.subTest(raw=raw):
                self.assertEqual(self.resources(raw), ([], []))

    def test_arbitrary_set_vnc_and_watchdog_options_not_implicitly_trusted(self):
        for raw in ('-set device.scsi0.drive=/dev/sda',
                    '-set device.other.host=0000:01:00.0',
                    '-vnc unix:/tmp/shared.sock', '-vnc :77,websocket=1234',
                    '-watchdog-action unknown',
                    '-device i6300esb,host=/dev/watchdog'):
            with self.subTest(raw=raw):
                self.assertTrue(self.resources(raw)[1])

    def test_real_vfio_is_correlated_with_native_hostpci(self):
        resources, unknown = self.resources('-device vfio-pci,host=0000:01:00.0')
        expected, _ = pve.hardware_resources({"hostpci0": "01:00.0"}, "pve-a", "lab",
                                            {}, {"0000:01:00.0": "4"}, {})
        self.assertFalse(unknown)
        self.assertEqual(resources, expected)

    def test_real_usb_is_correlated(self):
        resources, unknown = self.resources('-device usb-host,vendorid=0x1234,productid=0xabcd')
        self.assertEqual(resources, ["lab/pve-a/usb:1-2"])
        self.assertFalse(unknown)
        self.assertEqual(self.resources('-device usb-host,hostbus=1,hostport=2')[0], resources)

    def test_actual_host_device_and_unknown_arguments_remain_blocked(self):
        for raw in ('-drive file=/dev/sda,format=raw',
                    '-device vfio-pci,sysfsdev=/sys/bus/mdev/devices/example',
                    '-device usb-host,hostbus=1,hostaddr=5',
                    '-device mysterious,id=private-value',
                    '-audiodev alsa,id=real',
                    '-readconfig /tmp/config',
                    '-serial /dev/ttyUSB0'):
            with self.subTest(raw=raw):
                _, unknown = self.resources(raw)
                self.assertTrue(unknown)
                self.assertNotIn("private-value", str(unknown))

    def test_remote_select_only_exports_sanitized_evidence(self):
        namespace = {}
        exec(pve.PROBE.split('node = socket.gethostname()', 1)[0], namespace)
        raw = '-name very-private-name -audiodev none,id=audio1'
        selected = namespace["selected"]({"args": raw, "net0": "virtio=BC:24:11:12:34:56"})
        self.assertNotIn("very-private-name", str(selected))
        self.assertEqual(selected["args"], classify_qemu_args(raw))
        self.assertNotEqual(selected["args"]["digest"], classify_qemu_args("-name different")["digest"])
