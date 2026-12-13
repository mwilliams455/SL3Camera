import io
import sys
import tarfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"tools"))
import sl3p_oss1l as m


def fixture(content):
    buf = io.BytesIO()
    with tarfile.open(mode="w:gz", fileobj=buf) as tf:
        for name, payload in content.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


class OssTests(unittest.TestCase):
    def test_member_identity(self):
        data = b"abc"
        raw = fixture({"d":data, "z":data+b"!"})
        expected = {3: [(6, m.sha256(data).hexdigest())]}
        self.assertEqual(m.scan_tar(raw, expected)["matching_whole_sections"], [["d",6]])

    def test_exact_casefold(self):
        raw = fixture({"a": b"lut_data2 lut_data_extra code_lut_data",
                       "b": b"LUT_Data\0lut_data MC7251"})
        result = m.scan_tar(raw, {})
        self.assertEqual(result["token_files"], {"lut_data":1, "mc7251":1})
        self.assertEqual(result["sample_paths"]["lut_data"], ["b"])

    def test_config(self):
        raw = fixture({"pvc04v_defconfig":b"CONFIG_SYS_TEXT_BASE=0x8000\n# DTB_ADDRESS: 0x9000"})
        out = m.scan_tar(raw, {})
        self.assertEqual(out["config_addresses"]["pvc04v_defconfig"]["DTB_ADDRESS"], "0x9000")
