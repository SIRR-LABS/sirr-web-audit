"""Desktop entry-point lifecycle without requiring a display."""
import contextlib
import io
import unittest
from unittest.mock import Mock, patch
import tkinter as tk

import workstation_cli as w


class WorkstationCLITests(unittest.TestCase):
    def launch(self):
        stderr=io.StringIO()
        with contextlib.redirect_stderr(stderr):
            status=w.main(['desktop','bundle'])
        return status,stderr.getvalue()

    def test_headless_error(self):
        with patch.object(w.n,'verify'),patch.object(tk,'Tk',side_effect=tk.TclError('fixture display')):
            status,error=self.launch()
        self.assertEqual(status,2)
        self.assertIn('Desktop unavailable: fixture display',error)
        self.assertNotIn('Traceback',error)

    def test_initialization_failure_closes_window(self):
        root=Mock()
        with patch.object(w.n,'verify'),patch.object(tk,'Tk',return_value=root),patch.object(w.c,'Center',side_effect=tk.TclError('fixture widget')):
            status,error=self.launch()
        self.assertEqual(status,2)
        self.assertIn('fixture widget',error)
        root.destroy.assert_called_once()
        root.mainloop.assert_not_called()

    def test_normal_close(self):
        root=Mock(); root.destroy.side_effect=tk.TclError('already closed')
        with patch.object(w.n,'verify'),patch.object(tk,'Tk',return_value=root),patch.object(w.c,'Center'):
            status,error=self.launch()
        self.assertEqual((status,error),(0,''))
        root.mainloop.assert_called_once()
        root.destroy.assert_called_once()
