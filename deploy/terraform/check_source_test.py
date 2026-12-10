import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).parent
spec = importlib.util.spec_from_file_location("check_source", ROOT / "check-source.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

RECORD = "resource.google_dns_record_set.stoop.tf"
IPS = '["185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153"]'


def add(name, text):
    def edit(root):
        (root / name).write_text(text, encoding="utf-8")
    return edit


def replace(name, old, new):
    def edit(root):
        path = root / name
        text = path.read_text(encoding="utf-8")
        if old not in text:
            raise AssertionError(f"fixture text not found in {name}: {old!r}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return edit


class SourceGateTest(unittest.TestCase):
    def mutated_root(self, edit):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name) / "root"
        shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns("__pycache__", ".terraform"))
        edit(root)
        return root

    def assertRejected(self, edit, message):
        with self.assertRaisesRegex(ValueError, message):
            gate.check_root(self.mutated_root(edit))

    def test_current_root_is_accepted(self):
        self.assertTrue(gate.check_root(ROOT))

    def test_executable_and_indirect_constructs_are_rejected(self):
        cases = [
            (add("extra.tf", 'data "google_dns_managed_zone" "other" {\n  name = "x"\n}\n'),
             "block type is not allowed: data"),
            (add("extra.tf", 'module "x" {\n  source = "./x"\n}\n'), "block type is not allowed: module"),
            (add("extra.tf", 'locals {\n  a = "b"\n}\n'), "block type is not allowed: locals"),
            (add("extra.tf", 'variable "x" {\n}\n'), "block type is not allowed: variable"),
            (add("extra.tf", 'output "x" {\n  value = "y"\n}\n'), "block type is not allowed: output"),
            (add("extra.tf", 'x = "y"\n'), "top-level argument is not allowed"),
            (replace(RECORD, "  lifecycle {",
                     '  provisioner "local-exec" {\n    command = "true"\n  }\n\n  lifecycle {'),
             "resource block is not allowed: provisioner"),
            (replace(RECORD, IPS, 'file("ips.txt")'), "function calls, indexing and splats are not allowed"),
            (replace(RECORD, 'name         = "stoop.build."', 'name         = "${var.zone}"'),
             "template interpolation is not allowed"),
            (replace(RECORD, IPS, "<<EOT"), "unsupported syntax"),
            (replace(RECORD, '  project      = "waldrip-net"', '  project      = "waldrip-net"\n  count        = 1'),
             "google_dns_record_set argument not allowed: count"),
            (replace(RECORD, '  project      = "waldrip-net"', '  project      = "waldrip-net"\n  depends_on   = []'),
             "google_dns_record_set argument not allowed: depends_on"),
            (replace(RECORD, "    prevent_destroy = true", "    prevent_destroy = true\n    create_before_destroy = true"),
             "lifecycle argument not allowed: create_before_destroy"),
            (replace(RECORD, "managed_zone = google_dns_managed_zone.stoop_build.name",
                     'managed_zone = "stoop-build"'),
             "managed_zone must reference the managed zone name"),
            (replace("provider.google.tf", '  project = "waldrip-net"',
                     '  project = "waldrip-net"\n  dns_custom_endpoint = "https://example.invalid/"'),
             "provider argument not allowed: dns_custom_endpoint"),
            (replace("provider.google.tf", '  project = "waldrip-net"', '  project = "waldrip-net"\n  alias = "x"'),
             "provider argument not allowed: alias"),
            (replace("terraform.tf", 'bucket = "stoop-build-dns-tfstate"', 'bucket = "other-bucket"'),
             "backend bucket must be 'stoop-build-dns-tfstate'"),
            (replace("terraform.tf", "  required_providers {",
                     '  required_providers {\n    random = {\n      source  = "hashicorp/random"\n'
                     '      version = "3.0.0"\n    }'),
             "only the google provider may be required"),
            (replace("terraform.tf", "terraform {", 'terraform {\n  cloud {\n    organization = "x"\n  }'),
             "terraform block is not allowed: cloud"),
            (replace("import.tf", "to = google_dns_managed_zone.stoop_build", "to = google_dns_record_set.metrics"),
             "import target is not allowed"),
            (replace("import.tf", 'id = "projects/waldrip-net/managedZones/stoop-build"',
                     'id = "projects/other/managedZones/stoop-build"'),
             "import id must be"),
            (add("terraform.tfvars", 'x = "y"\n'), "file is not allowed in the Terraform root: terraform.tfvars"),
            (add("override.tf.json", "{}\n"), "file is not allowed in the Terraform root: override.tf.json"),
            (replace(".terraform.lock.hcl", '  version     = "8.12.0"', '  version     = "8.13.0"'),
             "lock file version must be"),
        ]
        for index, (edit, message) in enumerate(cases):
            with self.subTest(case=index, message=message):
                self.assertRejected(edit, message)


if __name__ == "__main__":
    unittest.main()
