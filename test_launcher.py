"""Launcher and tray behaviour, run with hidden windows and stubbed native dialogs.

Never touches the real %APPDATA%, the clipboard or any vault.
"""
import os
import queue
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("CRYPTHAVEN_TLS_DIR", tempfile.mkdtemp(prefix="crypthaven-test-tls-"))

import crypthaven_launcher as L  # noqa: E402
import crypthaven_server as cs  # noqa: E402

try:
    import tkinter
    tkinter.Tk().destroy()
    HAVE_TK = True
except Exception:  # pragma: no cover - headless CI without Tk
    HAVE_TK = False


def make_folder(root, name, files=(), data=True):
    path = os.path.join(root, name)
    os.makedirs(os.path.join(path, "data") if data else path, exist_ok=True)
    for file_name in files:
        open(os.path.join(path, file_name), "wb").close()
    return path


class DescribeFolderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = self.temp.name

    def tearDown(self):
        self.temp.cleanup()

    def test_classifies_without_writing(self):
        cases = {
            "v3": make_folder(self.root, "v3", ["vault_index.json", "vault_key_envelope.json"]),
            "v2": make_folder(self.root, "v2", ["vault_index.json", "vault_salt.bin", "vault_dek.bin"]),
            "legacy": make_folder(self.root, "v1", ["vault_index.json", "vault_salt.bin"]),
            "damaged": make_folder(self.root, "broken", ["vault_key_envelope.json"]),
            "empty": make_folder(self.root, "empty", data=False),
            "folder": make_folder(self.root, "photos", ["holiday.jpg"], data=False),
        }
        before = {path: sorted(os.listdir(path)) for path in cases.values()}
        for expected, path in cases.items():
            self.assertEqual(L.describe_folder(path, cs.vault_metadata_state), expected, path)
        self.assertEqual(L.describe_folder(os.path.join(self.root, "nope"), cs.vault_metadata_state), "missing")
        self.assertEqual(before, {path: sorted(os.listdir(path)) for path in cases.values()})

    def test_existing_data_folder_alone_counts_as_empty(self):
        path = make_folder(self.root, "fresh")  # what initialize_vault_folder leaves behind
        self.assertEqual(L.describe_folder(path, cs.vault_metadata_state), "empty")


@unittest.skipUnless(HAVE_TK, "Tk not available")
class PickerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = self.temp.name
        self.vault = make_folder(root, "Family", ["vault_index.json", "vault_key_envelope.json"])
        self.photos = make_folder(root, "Photos", ["a.jpg"], data=False)
        self.missing = os.path.join(root, "Unplugged")
        self.saved, self.removed, self.initialized = [], [], []

    def tearDown(self):
        self.temp.cleanup()

    def picker(self, history):
        picker = L.VaultPicker(
            version="test", history=history, state_fn=cs.vault_metadata_state, brand_mark=cs.draw_brand_mark,
            initialize=lambda path: self.initialized.append(path) or True,
            remove_from_history=self.removed.append, options={"allow_downloads": False, "allow_shutdown": True},
            save_options=self.saved.append, dark=True)
        picker.root.withdraw()
        for row in picker.rows:
            row.state = L.describe_folder(row.path, cs.vault_metadata_state)
        return picker

    def test_open_vault_returns_path_and_toggles(self):
        picker = self.picker([self.vault, self.photos])
        self.assertIs(picker.selected, picker.rows[0])
        picker.downloads.set(True)
        picker.open_selected()
        self.assertEqual(picker.result, (self.vault, True, True))
        self.assertEqual(self.saved[-1], {"allow_downloads": True, "allow_shutdown": True})
        self.assertEqual(self.initialized, [])

    def test_missing_folder_is_refused(self):
        picker = self.picker([self.missing])
        with mock.patch.object(L.messagebox, "showerror") as error:
            picker.open_selected()
        error.assert_called_once()
        self.assertIsNone(picker.result)
        picker.close()

    def test_non_vault_folder_needs_confirmation_and_is_never_encrypted(self):
        picker = self.picker([self.photos])
        with mock.patch.object(L.messagebox, "askyesno", return_value=False) as ask:
            picker.open_selected()
        self.assertEqual(ask.call_args.kwargs.get("icon"), "warning")
        self.assertIn("won’t be encrypted", ask.call_args.args[1])
        self.assertIsNone(picker.result)
        self.assertEqual(self.initialized, [])
        with mock.patch.object(L.messagebox, "askyesno", return_value=True):
            picker.open_selected()
        self.assertEqual(self.initialized, [self.photos])
        self.assertEqual(picker.result[0], self.photos)

    def test_keyboard_navigation_and_remove(self):
        picker = self.picker([self.vault, self.photos, self.missing])
        picker.move(1)
        self.assertEqual(picker.selected.path, self.photos)
        picker.move(5)
        self.assertEqual(picker.selected.path, self.missing)
        picker.remove_selected()
        self.assertEqual(self.removed, [self.missing])
        self.assertEqual([row.path for row in picker.rows], [self.vault, self.photos])
        self.assertEqual(picker.selected.path, self.photos)
        picker.close()

    def test_empty_history_shows_empty_state(self):
        picker = self.picker([])
        self.assertEqual(picker.rows, [])
        self.assertFalse(picker.open_btn.enabled)
        picker.close()


@unittest.skipUnless(HAVE_TK, "Tk not available")
class StatusWindowTests(unittest.TestCase):
    def test_tray_actions_end_the_window(self):
        for action in ("switch", "quit"):
            actions = queue.Queue()
            actions.put("show")
            actions.put(action)
            with mock.patch.object(L.StatusWindow, "show") as show:
                result = L.run_status_window(
                    show=False, version="test", vault_path=r"C:\Vaults\Family", local_url="https://localhost:8443",
                    lan_urls=["https://192.168.1.20:8443"], lan_note="", tls_summary="test", brand_mark=cs.draw_brand_mark,
                    open_gallery=lambda: None, notify=lambda message: None, actions=actions, dark=False)
            self.assertEqual(result, action)
            show.assert_called_once()


class OptionsAndTrayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        # APPDATA on Windows, XDG_CONFIG_HOME on Linux: never the real user config.
        self.env = mock.patch.dict(os.environ, {"APPDATA": self.temp.name, "XDG_CONFIG_HOME": self.temp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_options_round_trip_and_defaults(self):
        with mock.patch.object(cs, "ALLOW_DOWNLOADS", True), mock.patch.object(cs, "ENABLE_REMOTE_SHUTDOWN", False):
            self.assertEqual(cs.load_launcher_options(), {"allow_downloads": True, "allow_shutdown": False})
            cs.add_to_vault_history(self.temp.name)
            cs.save_launcher_options({"allow_downloads": False, "allow_shutdown": True})
            self.assertEqual(cs.load_launcher_options(), {"allow_downloads": False, "allow_shutdown": True})
            self.assertEqual(cs.load_vault_history(), [os.path.abspath(self.temp.name)])  # other settings kept

    def test_tray_menu_is_plain_and_complete(self):
        try:
            import pystray  # noqa: F401  (no tray backend on a headless Linux runner)
        except Exception as exc:
            self.skipTest(f"pystray unavailable: {exc}")
        with mock.patch.object(cs, "LAN_IPS", ["192.168.1.20"]), mock.patch.object(cs, "HTTPS_PORT", 8443):
            menu = cs.build_tray_menu(gui_session=True)
            labels = [item.text for item in menu.items if item.text and item is not __import__('pystray').Menu.SEPARATOR]
            self.assertEqual(cs.lan_gallery_urls(), ["https://192.168.1.20:8443"])
        self.assertEqual(labels, ["Open gallery", "Show CryptHaven", "Copy phone link", "Back up to Google Drive",
                                  "Switch vault…", "Quit CryptHaven"])
        self.assertTrue(all(label.isascii() or label.endswith("…") for label in labels))
        self.assertTrue(menu.items[0].default)

    def test_tray_switch_and_quit_go_to_the_window_in_gui_mode(self):
        posted = []
        with mock.patch.object(cs, "TRAY_POST", posted.append), mock.patch.object(cs, "stop_servers") as stop:
            cs.on_switch_vault(None, None)
            cs.on_exit_server(None, None)
        self.assertEqual(posted, ["switch", "quit"])
        stop.assert_not_called()


if __name__ == "__main__":
    unittest.main()
