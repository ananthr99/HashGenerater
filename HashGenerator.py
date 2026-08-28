"""
Hash Key Generator
-------------------
Produces a deterministic SHA-512 hash key from 8 input parameters:
  Customer ID, On Air Date, Site Count, Company Name,
  Country, Product, Expiry Date, Account Time Zone.

The equation result (E) is computed by combining all parameters
into a weighted numeric sum, then mixing it with bit-rotation and XOR.
E is appended to the canonical message, which is then hashed with SHA-512
to produce the final key.  Same inputs always yield the same key.

Run:  python HashGenerator.py
"""

import tkinter as tk
from tkinter import ttk, messagebox
import hashlib
from datetime import date


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Prime base for the polynomial rolling hash
P = 131

# Large Mersenne prime (2^61 - 1) used as the modulus throughout.
# Keeps all intermediate values in a well-defined numeric range.
M = (1 << 61) - 1

# Independent large-prime weights assigned to each parameter in the equation.
# Using a distinct prime per parameter ensures a change in any single input
# produces a noticeably different equation result.
W1, W2, W3, W4, W5, W6, W7, W8 = (
    1000000007, 998244353, 999999937, 100000007,
    100000019, 100000037, 100000039, 100000049,
)


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def canon_str(s: str) -> str:
    """Strip surrounding whitespace and lowercase a string.
    Applied to all string parameters so that 'Africa' and ' africa '
    are treated identically."""
    return s.strip().lower()


def epoch_days(d_str: str) -> int:
    """Convert a date string (YYYY/MM/DD or YYYY-MM-DD) to the number of
    days elapsed since the Unix epoch (1970-01-01).
    Using days (not timestamps) avoids any timezone ambiguity."""
    d_str = d_str.strip().replace("-", "/")
    y, m, d = map(int, d_str.split("/"))
    return (date(y, m, d) - date(1970, 1, 1)).days


def roll_hash(s: str) -> int:
    """Polynomial rolling hash of a string.
    Computes:  sum( P^i * ord(s[i]) )  mod M
    Produces a deterministic integer fingerprint for any string."""
    h = 0
    for i, ch in enumerate(s):
        h += ((P ** i) * ord(ch))
    return h % M


def rotl(x: int, r: int, bits: int = 61) -> int:
    """Rotate x left by r bits within a field of `bits` width.
    Bits shifted past the top wrap back to the low end.
    Used to diffuse bits across the equation result in a non-linear way."""
    x &= (1 << bits) - 1
    return ((x << r) | (x >> (bits - r))) & ((1 << bits) - 1)


# ---------------------------------------------------------------------------
# Core computation
# ---------------------------------------------------------------------------

def compute_equation(cust, onair_ep, sites, company, country, product, expiry_ep, tz):
    """Compute the numeric equation result E from all 8 parameters.

    Step 1 — Hash string parameters into integers with roll_hash.
    Step 2 — Form a weighted sum: each value is multiplied by its own
              large-prime weight so every parameter affects E differently.
    Step 3 — Apply a non-linear mixing pass (rotation + XOR) so that
              small input changes cascade into large output differences.
    """
    # Integer fingerprints for the four string parameters
    H_cust    = roll_hash(cust)
    H_company = roll_hash(company)
    H_country = roll_hash(country)
    H_product = roll_hash(product)

    # Weighted sum of all 8 parameters, kept within [0, M)
    e = (
        H_cust    * W1
        + onair_ep  * W2
        + sites     * W3
        + H_company * W4
        + H_country * W5
        + H_product * W6
        + expiry_ep * W7
        + tz        * W8
    ) % M

    # Non-linear mixing: rotate-left then XOR so the result is sensitive
    # to both the overall sum and the individual expiry and site/date values
    e = (rotl(e, 17) ^ rotl(expiry_ep, 29) ^ (sites * onair_ep)) % M
    return e


def generate_hash_key(customer_id, on_air_date, site_count, company_name,
                       country, product, expiry_date, tz_offset_sec):
    """Generate a deterministic SHA-512 hash key from the 8 input parameters.

    Process:
      1. Normalise all inputs (strip/lowercase strings, convert dates to epoch days).
      2. Compute the equation result E.
      3. Build a canonical message — a pipe-delimited string encoding every
         normalised input plus E.  The pipe format prevents ambiguous collisions
         (e.g. "ab|c" vs "a|bc").
      4. Return the SHA-512 hex digest of the canonical message.

    Returns: (equation_result, canonical_message, hash_key)
    """
    # Normalise all inputs so the same logical values always produce the same hash
    cust      = canon_str(customer_id)
    onair_ep  = epoch_days(on_air_date)
    sites     = int(site_count)
    company   = canon_str(company_name)
    country_c = canon_str(country)
    product_c = canon_str(product)
    expiry_ep = epoch_days(expiry_date)
    tz        = int(tz_offset_sec)

    # Compute the numeric equation result E
    e = compute_equation(cust, onair_ep, sites, company, country_c,
                          product_c, expiry_ep, tz)

    # Canonical message encodes every parameter and E in a fixed, unambiguous order
    canonical_message = "|".join([
        cust, str(onair_ep), str(sites), company,
        country_c, product_c, str(expiry_ep), str(tz), str(e)
    ])

    # SHA-512 of the canonical message is the final deterministic hash key
    hash_key = hashlib.sha512(canonical_message.encode("utf-8")).hexdigest()

    return e, canonical_message, hash_key


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

class HashKeyApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Hash Key Generator")
        self.geometry("1080x450")
        self.minsize(900, 400)
        self.resizable(True, True)

        pad = {"padx": 10, "pady": 5}

        # Root frame: two columns side by side
        root_frame = ttk.Frame(self, padding=10)
        root_frame.pack(fill="both", expand=True)
        root_frame.columnconfigure(0, weight=0)   # Left column: fixed width for inputs
        root_frame.columnconfigure(1, weight=1)   # Right column: stretches with window
        root_frame.rowconfigure(0, weight=1)

        # ── LEFT PANEL: all input parameters ────────────────────────────────
        left = ttk.LabelFrame(root_frame, text="Parameters", padding=8)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        # self.fields maps each label string to its tkinter StringVar
        self.fields = {}

        def add_field(label, default=""):
            """Create a label + entry row in the left panel and store the variable."""
            r = len(self.fields)
            ttk.Label(left, text=label).grid(row=r, column=0, sticky="w", **pad)
            var = tk.StringVar(value=default)
            ttk.Entry(left, textvariable=var, width=32).grid(row=r, column=1, sticky="w", **pad)
            self.fields[label] = var

        add_field("Customer ID")
        add_field("On Air Date (YYYY/MM/DD)")
        add_field("Site Count")
        add_field("Company Name")
        add_field("Country")
        add_field("Product")
        add_field("Expiry Date (YYYY/MM/DD)")
        add_field("Account Time Zone (seconds)")

        # Button to trigger hash computation (row 8, after the 8 input rows 0-7)
        ttk.Button(left, text="Generate Hash Key", command=self.on_generate).grid(
            row=8, column=0, columnspan=2, pady=(16, 4))

        # Status label shows success confirmation or is cleared on error
        self.status_var = tk.StringVar(value="")
        ttk.Label(left, textvariable=self.status_var, foreground="green", wraplength=360).grid(
            row=9, column=0, columnspan=2, pady=(2, 0))

        # ── RIGHT PANEL: computed output ─────────────────────────────────────
        right = ttk.LabelFrame(root_frame, text="Generated Output", padding=8)
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(5, weight=1)   # Hash key text box takes any extra vertical space

        # Equation result: the numeric value E computed from all 8 parameters
        ttk.Label(right, text="Equation Result (E):").grid(row=0, column=0, sticky="w", **pad)
        self.equation_text = tk.Text(right, height=2, wrap="char", font=("Courier", 10))
        self.equation_text.grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 6))

        # Canonical message: pipe-delimited string fed into SHA-512
        ttk.Label(right, text="Canonical Message:").grid(row=2, column=0, sticky="w", **pad)
        self.message_text = tk.Text(right, height=3, wrap="char", font=("Courier", 10))
        self.message_text.grid(row=3, column=0, sticky="ew", padx=10, pady=(0, 6))

        # Final hash key: SHA-512 hex digest of the canonical message
        ttk.Label(right, text="Final SHA-512 Hash Key:").grid(row=4, column=0, sticky="w", **pad)
        self.hash_text = tk.Text(right, height=5, wrap="char", font=("Courier", 10))
        self.hash_text.grid(row=5, column=0, sticky="nsew", padx=10, pady=(0, 6))

        ttk.Button(right, text="Copy Hash Key to Clipboard", command=self.copy_hash).grid(
            row=6, column=0, pady=(6, 2))

    def on_generate(self):
        """Read all input fields, compute the hash key, and display the results."""
        try:
            customer_id   = self.fields["Customer ID"].get()
            on_air_date   = self.fields["On Air Date (YYYY/MM/DD)"].get()
            site_count    = self.fields["Site Count"].get()
            company_name  = self.fields["Company Name"].get()
            country       = self.fields["Country"].get()
            product       = self.fields["Product"].get()
            expiry_date   = self.fields["Expiry Date (YYYY/MM/DD)"].get()
            tz_offset_sec = self.fields["Account Time Zone (seconds)"].get()

            # Basic validation before invoking the computation
            if not customer_id.strip():
                raise ValueError("Customer ID cannot be empty.")
            if not expiry_date.strip():
                raise ValueError("Expiry Date cannot be empty.")

            e, message, hash_key = generate_hash_key(
                customer_id, on_air_date, site_count, company_name,
                country, product, expiry_date, tz_offset_sec
            )

            # Populate the three output boxes
            self.equation_text.delete("1.0", "end")
            self.equation_text.insert("1.0", str(e))

            self.message_text.delete("1.0", "end")
            self.message_text.insert("1.0", message)

            self.hash_text.delete("1.0", "end")
            self.hash_text.insert("1.0", hash_key)

            self.status_var.set("Hash key generated successfully.")

        except Exception as exc:
            messagebox.showerror("Error", f"Could not generate hash key:\n{exc}")
            self.status_var.set("")

    def copy_hash(self):
        """Copy the displayed hash key to the system clipboard."""
        hash_key = self.hash_text.get("1.0", "end").strip()
        if not hash_key:
            messagebox.showwarning("Nothing to copy", "Generate a hash key first.")
            return
        self.clipboard_clear()
        self.clipboard_append(hash_key)
        self.status_var.set("Hash key copied to clipboard.")


if __name__ == "__main__":
    app = HashKeyApp()
    app.mainloop()
