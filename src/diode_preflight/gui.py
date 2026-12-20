"""Tkinter desktop GUI for diode-preflight.

A thin UI layer over the existing check/generate logic — no reimplementation. Two
tabs:

  * Check    — validate a manifest against a package (run_checks); colored results.
  * Generate — build a manifest from a package (generate_cdsmanifest / generate_tdf),
               optionally running ClamAV.

Signing is intentionally left to the CLI (it needs the external SDK signer env).

Run with:  diode-preflight-gui   (or ./bin/diode-preflight-gui)

Tkinter ships with Python, but some Python builds omit it (e.g. certain Homebrew
builds). If `import tkinter` fails, use a Python that includes Tk (on macOS the system
/usr/bin/python3 does; on Debian/Ubuntu `apt install python3-tk`; Homebrew
`brew install python-tk`).
"""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__

# Colors per status.
_STATUS_COLOR = {
    "PASS": "#1a7f37",
    "FAIL": "#cf222e",
    "WARN": "#9a6700",
    "SKIP": "#6e7781",
}


class DiodePreflightGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"Rob's DIODE Preflight {__version__}")
        self.geometry("860x640")
        self.minsize(720, 520)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self._check = CheckTab(nb)
        self._generate = GenerateTab(nb)
        self._sign = SignTab(nb)
        nb.add(self._check, text="Check")
        nb.add(self._generate, text="Generate")
        nb.add(self._sign, text="Sign")

        status = ttk.Label(
            self, text="Ready", relief="sunken", anchor="w", padding=(6, 2)
        )
        status.pack(fill="x", side="bottom")


def _browse_file(var: tk.StringVar, save: bool = False):
    path = (
        filedialog.asksaveasfilename()
        if save
        else filedialog.askopenfilename()
    )
    if path:
        var.set(path)


def _browse_dir(var: tk.StringVar):
    path = filedialog.askdirectory()
    if path:
        var.set(path)


class CheckTab(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=12)
        self._q: "queue.Queue" = queue.Queue()

        self.manifest = tk.StringVar()
        self.package = tk.StringVar()
        self.public_cert = tk.StringVar()
        self.source_region = tk.StringVar()
        self.dest_region = tk.StringVar()
        self.strict = tk.BooleanVar(value=False)

        self._build()

    def _build(self):
        row = 0

        def file_row(label, var, save=False):
            nonlocal row
            ttk.Label(self, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(self, textvariable=var, width=64).grid(
                row=row, column=1, sticky="we", padx=6
            )
            ttk.Button(
                self, text="Browse…", command=lambda: _browse_file(var, save)
            ).grid(row=row, column=2)
            row += 1

        file_row("Manifest (XML):", self.manifest)
        file_row("Package:", self.package)
        file_row("Public cert (optional):", self.public_cert)

        ttk.Label(self, text="Source region (optional):").grid(
            row=row, column=0, sticky="w", pady=3
        )
        ttk.Entry(self, textvariable=self.source_region, width=24).grid(
            row=row, column=1, sticky="w", padx=6
        )
        row += 1
        ttk.Label(self, text="Destination region (optional):").grid(
            row=row, column=0, sticky="w", pady=3
        )
        ttk.Entry(self, textvariable=self.dest_region, width=24).grid(
            row=row, column=1, sticky="w", padx=6
        )
        row += 1

        ttk.Checkbutton(
            self, text="Strict (treat warnings as failures)", variable=self.strict
        ).grid(row=row, column=1, sticky="w", pady=3)
        row += 1

        self.run_btn = ttk.Button(self, text="Run Preflight", command=self._run)
        self.run_btn.grid(row=row, column=1, sticky="w", pady=8)
        self.overall = ttk.Label(self, text="", font=("TkDefaultFont", 12, "bold"))
        self.overall.grid(row=row, column=2, sticky="w")
        row += 1

        # Results tree
        cols = ("status", "check", "detail")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=14)
        self.tree.heading("status", text="Status")
        self.tree.heading("check", text="Check")
        self.tree.heading("detail", text="Detail")
        self.tree.column("status", width=70, anchor="center")
        self.tree.column("check", width=240)
        self.tree.column("detail", width=460)
        self.tree.grid(row=row, column=0, columnspan=3, sticky="nsew", pady=(6, 0))
        for st, color in _STATUS_COLOR.items():
            self.tree.tag_configure(st, foreground=color)

        self.columnconfigure(1, weight=1)
        self.rowconfigure(row, weight=1)

    def _run(self):
        manifest = self.manifest.get().strip()
        package = self.package.get().strip()
        if not manifest or not package:
            messagebox.showwarning(
                "Missing input", "Please select both a manifest and a package."
            )
            return
        self.run_btn.config(state="disabled")
        self.overall.config(text="Running…", foreground="#6e7781")
        for item in self.tree.get_children():
            self.tree.delete(item)

        # Run off the UI thread so the window stays responsive (hashing/ClamAV can
        # take a while on big packages).
        threading.Thread(target=self._worker, daemon=True).start()
        self.after(100, self._poll)

    def _worker(self):
        try:
            from .checks import run_checks
            from .policy import load_policy

            report = run_checks(
                manifest_path=self.manifest.get().strip(),
                package_path=self.package.get().strip(),
                policy=load_policy(),
                public_cert=self.public_cert.get().strip() or None,
                source_region=self.source_region.get().strip() or None,
                destination_region=self.dest_region.get().strip() or None,
            )
            self._q.put(("done", report))
        except Exception as exc:  # surface any error in the UI rather than crashing
            self._q.put(("error", exc))

    def _poll(self):
        try:
            kind, payload = self._q.get_nowait()
        except queue.Empty:
            self.after(100, self._poll)
            return

        self.run_btn.config(state="normal")
        if kind == "error":
            self.overall.config(text="ERROR", foreground=_STATUS_COLOR["FAIL"])
            messagebox.showerror("Preflight error", str(payload))
            return

        report = payload
        for r in report.results:
            self.tree.insert(
                "", "end",
                values=(r.status.value, f"{r.check_id}  {r.title}", r.detail),
                tags=(r.status.value,),
            )
        strict = self.strict.get()
        failed = report.exit_code(strict=strict) != 0
        self.overall.config(
            text="FAIL" if failed else "PASS",
            foreground=_STATUS_COLOR["FAIL"] if failed else _STATUS_COLOR["PASS"],
        )


class GenerateTab(ttk.Frame):
    ARCHES = [
        "x86_64", "amd64", "i386", "i686", "ia64", "armv6l", "armv7l",
        "ppc64le", "s390x", "64-bit", "32-bit", "noarch", "none",
    ]

    def __init__(self, master):
        super().__init__(master, padding=12)
        self._q: "queue.Queue" = queue.Queue()

        self.package = tk.StringVar()
        self.out = tk.StringVar()
        self.originator = tk.StringVar()
        self.product = tk.StringVar()
        self.payload_version = tk.StringVar()
        self.arch = tk.StringVar(value="x86_64")
        self.fmt = tk.StringVar(value="cdsmanifest")
        self.block_size = tk.StringVar(value="128")
        self.hash_type = tk.StringVar(value="SHA256")
        self.scan_clamav = tk.BooleanVar(value=False)
        # manual virus scan (used when ClamAV is off)
        self.vs_vendor = tk.StringVar()
        self.vs_version = tk.StringVar()
        self.vs_date = tk.StringVar()
        self.vs_result = tk.StringVar(value="clean")

        self._build()

    def _build(self):
        row = 0

        def entry_row(label, var, width=48):
            nonlocal row
            ttk.Label(self, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(self, textvariable=var, width=width).grid(
                row=row, column=1, columnspan=2, sticky="we", padx=6
            )
            row += 1

        # package + output with browse
        ttk.Label(self, text="Package:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(self, textvariable=self.package, width=56).grid(
            row=row, column=1, sticky="we", padx=6
        )
        ttk.Button(self, text="Browse…", command=lambda: _browse_file(self.package)).grid(
            row=row, column=2
        )
        row += 1
        ttk.Label(self, text="Output manifest:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(self, textvariable=self.out, width=56).grid(
            row=row, column=1, sticky="we", padx=6
        )
        ttk.Button(
            self, text="Save as…", command=lambda: _browse_file(self.out, save=True)
        ).grid(row=row, column=2)
        row += 1

        entry_row("Originator:", self.originator)
        entry_row("Product:", self.product)
        entry_row("Payload version:", self.payload_version)

        ttk.Label(self, text="Arch:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Combobox(
            self, textvariable=self.arch, values=self.ARCHES, width=16, state="readonly"
        ).grid(row=row, column=1, sticky="w", padx=6)
        row += 1

        ttk.Label(self, text="Format:").grid(row=row, column=0, sticky="w", pady=3)
        fr = ttk.Frame(self)
        ttk.Radiobutton(fr, text="cdsmanifest", variable=self.fmt, value="cdsmanifest").pack(side="left")
        ttk.Radiobutton(fr, text="tdf (unsigned)", variable=self.fmt, value="tdf").pack(side="left", padx=(10, 0))
        fr.grid(row=row, column=1, sticky="w", padx=6)
        row += 1

        ttk.Label(self, text="Block size (MiB):").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Combobox(
            self, textvariable=self.block_size, values=["128", "256", "512"],
            width=8, state="readonly",
        ).grid(row=row, column=1, sticky="w", padx=6)
        row += 1
        ttk.Label(self, text="Hash type:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Combobox(
            self, textvariable=self.hash_type, values=["SHA256", "SHA384", "SHA512"],
            width=10, state="readonly",
        ).grid(row=row, column=1, sticky="w", padx=6)
        row += 1

        ttk.Checkbutton(
            self, text="Scan with ClamAV (records a real scan; requires clamscan)",
            variable=self.scan_clamav, command=self._toggle_scan_fields,
        ).grid(row=row, column=1, columnspan=2, sticky="w", pady=3)
        row += 1

        # Manual virus-scan group (disabled when ClamAV is checked)
        self.vs_frame = ttk.LabelFrame(self, text="Manual virus-scan entry", padding=8)
        self.vs_frame.grid(row=row, column=0, columnspan=3, sticky="we", pady=6)
        ttk.Label(self.vs_frame, text="Vendor").grid(row=0, column=0, padx=4)
        ttk.Entry(self.vs_frame, textvariable=self.vs_vendor, width=14).grid(row=0, column=1)
        ttk.Label(self.vs_frame, text="Version").grid(row=0, column=2, padx=4)
        ttk.Entry(self.vs_frame, textvariable=self.vs_version, width=12).grid(row=0, column=3)
        ttk.Label(self.vs_frame, text="Date (RFC3339)").grid(row=0, column=4, padx=4)
        ttk.Entry(self.vs_frame, textvariable=self.vs_date, width=22).grid(row=0, column=5)
        ttk.Label(self.vs_frame, text="Result").grid(row=0, column=6, padx=4)
        ttk.Combobox(
            self.vs_frame, textvariable=self.vs_result, values=["clean", "pass"],
            width=8, state="readonly",
        ).grid(row=0, column=7)
        row += 1

        self.gen_btn = ttk.Button(self, text="Generate manifest", command=self._run)
        self.gen_btn.grid(row=row, column=1, sticky="w", pady=8)
        row += 1

        self.log = tk.Text(self, height=8, wrap="word")
        self.log.grid(row=row, column=0, columnspan=3, sticky="nsew")
        self.columnconfigure(1, weight=1)
        self.rowconfigure(row, weight=1)

    def _toggle_scan_fields(self):
        state = "disabled" if self.scan_clamav.get() else "normal"
        for child in self.vs_frame.winfo_children():
            try:
                child.configure(state=state)
            except tk.TclError:
                pass

    def _logln(self, text):
        self.log.insert("end", text + "\n")
        self.log.see("end")

    def _run(self):
        pkg = self.package.get().strip()
        out = self.out.get().strip()
        if not pkg or not out:
            messagebox.showwarning("Missing input", "Select a package and an output path.")
            return
        if not all(v.get().strip() for v in (self.originator, self.product, self.payload_version)):
            messagebox.showwarning("Missing input", "Originator, product, and payload version are required.")
            return
        self.gen_btn.config(state="disabled")
        self._logln("Generating…")
        threading.Thread(target=self._worker, daemon=True).start()
        self.after(100, self._poll)

    def _worker(self):
        try:
            from .generate import (
                ManifestInputs, VirusScanInput, generate_cdsmanifest, generate_tdf,
            )

            scans = []
            if self.scan_clamav.get():
                from .clamav import scan_to_virus_scan_input

                scans.append(scan_to_virus_scan_input(self.package.get().strip()))
            else:
                scans.append(VirusScanInput(
                    vendor=self.vs_vendor.get().strip() or "Unknown",
                    version=self.vs_version.get().strip() or "0",
                    signature_date=self.vs_date.get().strip() or "2026-01-01T00:00:00Z",
                    result=self.vs_result.get().strip() or "clean",
                ))

            inp = ManifestInputs(
                originator=self.originator.get().strip(),
                product=self.product.get().strip(),
                payload_version=self.payload_version.get().strip(),
                arch=self.arch.get().strip(),
                block_size_human=int(self.block_size.get()),
                hash_type=self.hash_type.get(),
                virus_scans=scans,
            )
            pkg = self.package.get().strip()
            if self.fmt.get() == "tdf":
                xml = generate_tdf(pkg, inp, payload_uri=os.path.basename(pkg))
            else:
                xml = generate_cdsmanifest(pkg, inp)
            out = self.out.get().strip()
            with open(out, "wb") as fh:
                fh.write(xml)
            self._q.put(("done", out))
        except Exception as exc:
            self._q.put(("error", exc))

    def _poll(self):
        try:
            kind, payload = self._q.get_nowait()
        except queue.Empty:
            self.after(100, self._poll)
            return
        self.gen_btn.config(state="normal")
        if kind == "error":
            self._logln(f"ERROR: {payload}")
            messagebox.showerror("Generate error", str(payload))
        else:
            self._logln(f"Wrote {payload}")
            if self.fmt.get() == "tdf":
                self._logln("Note: TDF output is UNSIGNED — sign it with the SDK signer before transfer.")
            messagebox.showinfo("Done", f"Manifest written to:\n{payload}")


class SignTab(ttk.Frame):
    """Sign a TDF manifest by shelling out to the SDK's pyManifestGeneratorSigner.

    Takes an UNSIGNED TDF manifest (e.g. from the Generate tab with format = tdf) and
    produces a signed one. Mirrors the CLI `generate --sign-with` / signer flow via
    sign_hook.run_signer — no signing is reimplemented here.
    """

    def __init__(self, master):
        super().__init__(master, padding=12)
        self._q: "queue.Queue" = queue.Queue()

        self.unsigned = tk.StringVar()
        self.output = tk.StringVar()
        self.signer_path = tk.StringVar()
        self.signer_python = tk.StringVar()
        self.method = tk.StringVar(value="priv-pub")
        self.region = tk.StringVar(value="us-east-1")
        # priv-pub
        self.private_key = tk.StringVar()
        self.public_cert = tk.StringVar()
        self.passphrase = tk.StringVar()
        # kms
        self.kms_arn = tk.StringVar()
        self.issuer = tk.StringVar()
        self.subject = tk.StringVar()

        self._build()
        self._toggle_method()

    def _build(self):
        row = 0

        def file_row(label, var, browse):
            nonlocal row
            ttk.Label(self, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(self, textvariable=var, width=56).grid(
                row=row, column=1, sticky="we", padx=6
            )
            ttk.Button(self, text="Browse…", command=browse).grid(row=row, column=2)
            row += 1

        file_row("Unsigned TDF manifest:", self.unsigned,
                 lambda: _browse_file(self.unsigned))
        file_row("Signed output:", self.output,
                 lambda: _browse_file(self.output, save=True))
        file_row("Signer dir (generator-signer-cli):", self.signer_path,
                 lambda: _browse_dir(self.signer_path))
        file_row("Signer Python interpreter:", self.signer_python,
                 lambda: _browse_file(self.signer_python))

        ttk.Label(self, text="Region:").grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(self, textvariable=self.region, width=20).grid(
            row=row, column=1, sticky="w", padx=6
        )
        row += 1

        ttk.Label(self, text="Method:").grid(row=row, column=0, sticky="w", pady=3)
        mf = ttk.Frame(self)
        ttk.Radiobutton(mf, text="private/public key", variable=self.method,
                        value="priv-pub", command=self._toggle_method).pack(side="left")
        ttk.Radiobutton(mf, text="KMS", variable=self.method,
                        value="kms", command=self._toggle_method).pack(side="left", padx=(10, 0))
        mf.grid(row=row, column=1, sticky="w", padx=6)
        row += 1

        # priv-pub group
        self.pp_frame = ttk.LabelFrame(self, text="Private/public key", padding=8)
        self.pp_frame.grid(row=row, column=0, columnspan=3, sticky="we", pady=6)
        ttk.Label(self.pp_frame, text="Private key:").grid(row=0, column=0, sticky="w")
        ttk.Entry(self.pp_frame, textvariable=self.private_key, width=46).grid(row=0, column=1, padx=4)
        ttk.Button(self.pp_frame, text="…", width=3,
                   command=lambda: _browse_file(self.private_key)).grid(row=0, column=2)
        ttk.Label(self.pp_frame, text="Public cert:").grid(row=1, column=0, sticky="w")
        ttk.Entry(self.pp_frame, textvariable=self.public_cert, width=46).grid(row=1, column=1, padx=4)
        ttk.Button(self.pp_frame, text="…", width=3,
                   command=lambda: _browse_file(self.public_cert)).grid(row=1, column=2)
        ttk.Label(self.pp_frame, text="Passphrase (optional):").grid(row=2, column=0, sticky="w")
        ttk.Entry(self.pp_frame, textvariable=self.passphrase, show="•", width=46).grid(row=2, column=1, padx=4)
        row += 1

        # kms group
        self.kms_frame = ttk.LabelFrame(self, text="KMS", padding=8)
        self.kms_frame.grid(row=row, column=0, columnspan=3, sticky="we", pady=6)
        ttk.Label(self.kms_frame, text="KMS key ARN/alias:").grid(row=0, column=0, sticky="w")
        ttk.Entry(self.kms_frame, textvariable=self.kms_arn, width=52).grid(row=0, column=1, columnspan=2, padx=4)
        ttk.Label(self.kms_frame, text="Issuer (optional):").grid(row=1, column=0, sticky="w")
        ttk.Entry(self.kms_frame, textvariable=self.issuer, width=30).grid(row=1, column=1, sticky="w", padx=4)
        ttk.Label(self.kms_frame, text="Subject (optional):").grid(row=2, column=0, sticky="w")
        ttk.Entry(self.kms_frame, textvariable=self.subject, width=30).grid(row=2, column=1, sticky="w", padx=4)
        row += 1

        self.sign_btn = ttk.Button(self, text="Sign manifest", command=self._run)
        self.sign_btn.grid(row=row, column=1, sticky="w", pady=8)
        row += 1

        self.log = tk.Text(self, height=8, wrap="word")
        self.log.grid(row=row, column=0, columnspan=3, sticky="nsew")
        self.columnconfigure(1, weight=1)
        self.rowconfigure(row, weight=1)

    def _toggle_method(self):
        pp = self.method.get() == "priv-pub"
        for child in self.pp_frame.winfo_children():
            try:
                child.configure(state="normal" if pp else "disabled")
            except tk.TclError:
                pass
        for child in self.kms_frame.winfo_children():
            try:
                child.configure(state="disabled" if pp else "normal")
            except tk.TclError:
                pass

    def _logln(self, text):
        self.log.insert("end", text + "\n")
        self.log.see("end")

    def _run(self):
        if not self.unsigned.get().strip() or not self.output.get().strip():
            messagebox.showwarning("Missing input",
                                   "Select an unsigned TDF manifest and a signed output path.")
            return
        if not self.signer_path.get().strip() or not self.signer_python.get().strip():
            messagebox.showwarning("Missing input",
                                   "Select the signer directory and the signer Python interpreter.")
            return
        self.sign_btn.config(state="disabled")
        self._logln("Signing…")
        threading.Thread(target=self._worker, daemon=True).start()
        self.after(100, self._poll)

    def _worker(self):
        try:
            from .sign_hook import SignRequest, run_signer

            req = SignRequest(
                signer_path=self.signer_path.get().strip(),
                method=self.method.get(),
                unsigned_tdf_path=self.unsigned.get().strip(),
                output_path=self.output.get().strip(),
                python_exe=self.signer_python.get().strip(),
                region=self.region.get().strip() or "us-east-1",
                private_key=self.private_key.get().strip() or None,
                public_cert=self.public_cert.get().strip() or None,
                passphrase=self.passphrase.get() or None,
                kms_arn=self.kms_arn.get().strip() or None,
                issuer=self.issuer.get().strip() or None,
                subject=self.subject.get().strip() or None,
            )
            self._q.put(("done", run_signer(req)))
        except Exception as exc:
            self._q.put(("error", exc))

    def _poll(self):
        try:
            kind, payload = self._q.get_nowait()
        except queue.Empty:
            self.after(100, self._poll)
            return
        self.sign_btn.config(state="normal")
        if kind == "error":
            self._logln(f"ERROR: {payload}")
            messagebox.showerror("Sign error", str(payload))
            return
        result = payload  # SignResult
        if result.ok:
            self._logln(result.detail)
            if result.stdout.strip():
                self._logln(result.stdout.strip())
            messagebox.showinfo("Signed", result.detail)
        else:
            self._logln(f"FAILED: {result.detail}")
            if result.stderr.strip():
                self._logln("--- signer stderr ---")
                self._logln(result.stderr.strip())
            messagebox.showerror("Sign failed", result.detail)


def main(argv=None):
    try:
        app = DiodePreflightGUI()
    except tk.TclError as exc:
        # Headless / no display.
        print(f"Cannot start GUI (no display?): {exc}", flush=True)
        return 2
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
