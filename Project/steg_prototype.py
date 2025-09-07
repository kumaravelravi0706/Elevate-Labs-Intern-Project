#!/usr/bin/env python3
import os
import struct
import hashlib
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from PIL import Image

# Try to enable drag and drop if tkinterdnd2 is available
try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    DND_AVAILABLE = True
except Exception:
    DND_AVAILABLE = False
    TkinterDnD = None  # fallback

# MAGIC must be a fixed-length byte sequence; parser uses len(MAGIC)
MAGIC = b"STEGv1\x00"          # magic header
VERSION = 1
# Header layout:
# MAGIC (len(MAGIC) bytes) |
# flags (1 byte)  -> bit0: is_text, bit1: encrypted
# name_len (2 bytes, big-endian)
# data_len (4 bytes, big-endian)
# name bytes (name_len)
# data bytes (data_len)

FLAG_IS_TEXT = 0b00000001
FLAG_ENCRYPT = 0b00000010


# ------------------------- Bit helpers -------------------------
def _bytes_to_bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def _bits_to_bytes(bits_iter, n_bits: int) -> bytes:
    out = bytearray()
    byte = 0
    for i, bit in enumerate(bits_iter, 1):
        byte = (byte << 1) | (bit & 1)
        if i % 8 == 0:
            out.append(byte)
            byte = 0
        if i >= n_bits:
            break
    return bytes(out)


# ------------------------- XOR "encryption" -------------------------
def xor_encrypt(data: bytes, password: str) -> bytes:
    if not password:
        return data
    key = hashlib.sha256(password.encode("utf-8")).digest()
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


# ------------------------- Payload packing -------------------------
def build_payload(is_text: bool, name: str, data: bytes, password: str or None) -> bytes:
    encrypted = bool(password)
    flags = (FLAG_IS_TEXT if is_text else 0) | (FLAG_ENCRYPT if encrypted else 0)

    name_bytes = name.encode("utf-8") if (name and not is_text) else b""
    name_len = len(name_bytes)

    data_bytes = data
    if encrypted:
        data_bytes = xor_encrypt(data_bytes, password)

    header = bytearray()
    header += MAGIC
    header += struct.pack(">B", flags)
    header += struct.pack(">H", name_len)
    header += struct.pack(">I", len(data_bytes))

    payload = bytes(header) + name_bytes + data_bytes
    return payload


def parse_payload(payload: bytes, password_cb=None) -> dict:
    """Parse payload created by build_payload. Raises ValueError on problems."""
    len_magic = len(MAGIC)
    min_header = len_magic + 1 + 2 + 4  # magic + flags + name_len + data_len
    if len(payload) < min_header:
        raise ValueError("Payload too small or corrupt.")
    if payload[:len_magic] != MAGIC:
        raise ValueError("Invalid magic header. Not a valid stego payload.")

    idx = len_magic
    flags = payload[idx]
    idx += 1

    name_len = struct.unpack(">H", payload[idx:idx+2])[0]
    idx += 2

    data_len = struct.unpack(">I", payload[idx:idx+4])[0]
    idx += 4

    if len(payload) < idx + name_len + data_len:
        raise ValueError("Payload length mismatch; file may be corrupted.")

    name_bytes = payload[idx:idx+name_len]
    idx += name_len
    data_bytes = payload[idx:idx+data_len]

    is_text = bool(flags & FLAG_IS_TEXT)
    encrypted = bool(flags & FLAG_ENCRYPT)

    name = name_bytes.decode("utf-8", errors="replace") if name_bytes else ""

    if encrypted:
        if password_cb is None:
            raise ValueError("Password required to decrypt.")
        password = password_cb()
        if not password:
            raise ValueError("Password required to decrypt.")
        data_bytes = xor_encrypt(data_bytes, password)

    return {
        "is_text": is_text,
        "encrypted": encrypted,
        "name": name,
        "data": data_bytes
    }


# ------------------------- LSB embed/extract -------------------------
def image_capacity_bytes(img: Image.Image) -> int:
    w, h = img.size
    # Using 1 LSB of each channel (R,G,B) => 3 bits per pixel
    return (w * h * 3) // 8


def embed_payload_into_image(cover_path: str, payload: bytes, save_path: str) -> str:
    img = Image.open(cover_path).convert("RGB")
    cap = image_capacity_bytes(img)
    # We store payload length in bytes as 4-byte prefix (32 bits) when embedding
    total_bits = 32 + (len(payload) * 8)
    needed_bytes = (total_bits + 7) // 8

    if needed_bytes > cap:
        raise ValueError(f"Payload too large.\nCapacity: {cap} bytes, Needed: {needed_bytes} bytes.")

    pixels = list(img.getdata())
    channels = bytearray()
    for r, g, b in pixels:
        channels.extend([r, g, b])

    # Build bit stream: 32-bit big-endian length in bytes, then payload bytes
    length_prefix = struct.pack(">I", len(payload))
    bitstream = list(_bytes_to_bits(length_prefix + payload))

    if len(bitstream) > len(channels):
        raise ValueError("Internal error: Not enough channel bits. This should not happen.")

    # Embed bits into the LSB of each channel byte
    for i, bit in enumerate(bitstream):
        channels[i] = (channels[i] & 0xFE) | bit

    # Rebuild pixel tuples
    new_pixels = []
    it = iter(channels)
    for _ in range(len(pixels)):
        r = next(it)
        g = next(it)
        b = next(it)
        new_pixels.append((r, g, b))

    out = Image.new("RGB", img.size)
    out.putdata(new_pixels)

    # Ensure saving to PNG/BMP to avoid lossy compression
    ext = os.path.splitext(save_path)[1].lower()
    if ext not in [".png", ".bmp"]:
        save_path = os.path.splitext(save_path)[0] + ".png"

    out.save(save_path)
    return save_path


def extract_payload_from_image(stego_path: str) -> bytes:
    img = Image.open(stego_path).convert("RGB")
    pixels = list(img.getdata())
    channels = bytearray()
    for r, g, b in pixels:
        channels.extend([r, g, b])

    if len(channels) < 32:
        raise ValueError("Image too small or contains no stego data.")

    # Read first 32 bits => payload length in bytes
    first_32_bits = [(channels[i] & 1) for i in range(32)]
    length_bytes = _bits_to_bytes(iter(first_32_bits), 32)
    payload_len = struct.unpack(">I", length_bytes)[0]

    # Validate sizes
    cap_bytes = image_capacity_bytes(img)
    if payload_len > cap_bytes:
        raise ValueError("Declared payload length is larger than image capacity; file may be corrupted.")

    total_bits = payload_len * 8
    if 32 + total_bits > len(channels):
        raise ValueError("Image does not contain enough bits for the declared payload; file may be corrupted.")

    bits = [(channels[i] & 1) for i in range(32, 32 + total_bits)]
    payload = _bits_to_bytes(iter(bits), total_bits)
    return payload


# ------------------------- GUI -------------------------
class StegApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Steganography Tool - Image/File Hiding (LSB)")
        self.root.geometry("980x640")
        self._build_ui()

    def _build_ui(self):
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self.embed_frame = ttk.Frame(nb)
        self.extract_frame = ttk.Frame(nb)

        nb.add(self.embed_frame, text="Embed")
        nb.add(self.extract_frame, text="Extract")

        self._build_embed_ui(self.embed_frame)
        self._build_extract_ui(self.extract_frame)

    # ---------- EMBED TAB ----------
    def _build_embed_ui(self, frame):
        pad = {"padx": 8, "pady": 6}

        row0 = ttk.Frame(frame)
        row0.pack(fill="x", **pad)

        ttk.Label(row0, text="Cover Image (PNG/BMP):").pack(side="left")
        self.cover_entry = ttk.Entry(row0)
        self.cover_entry.pack(side="left", fill="x", expand=True, padx=(8, 8))
        ttk.Button(row0, text="Browse...", command=self._browse_cover).pack(side="left")

        dnd_text = "Drag & drop enabled" if DND_AVAILABLE else "Drag & drop not available"
        ttk.Label(frame, text=dnd_text, foreground="#555").pack(anchor="w", **pad)

        if DND_AVAILABLE:
            try:
                self.cover_entry.drop_target_register(DND_FILES)
                self.cover_entry.dnd_bind("<<Drop>>", self._on_drop_cover)
            except Exception:
                pass

        row1 = ttk.Frame(frame)
        row1.pack(fill="x", **pad)
        self.mode = tk.StringVar(value="text")
        ttk.Label(row1, text="Embed Mode:").pack(side="left")
        ttk.Radiobutton(row1, text="Text", variable=self.mode, value="text", command=self._toggle_mode).pack(side="left", padx=(8, 12))
        ttk.Radiobutton(row1, text="File", variable=self.mode, value="file", command=self._toggle_mode).pack(side="left")

        self.text_frame = ttk.LabelFrame(frame, text="Message (Text Mode)")
        self.text_frame.pack(fill="both", expand=True, **pad)
        self.text_widget = tk.Text(self.text_frame, height=10, wrap="word")
        self.text_widget.pack(fill="both", expand=True, padx=8, pady=8)

        self.file_frame = ttk.LabelFrame(frame, text="Payload File (File Mode)")
        self.file_entry = ttk.Entry(self.file_frame)
        self.file_browse = ttk.Button(self.file_frame, text="Browse...", command=self._browse_payload_file)
        self.file_entry.pack(side="left", fill="x", expand=True, padx=8, pady=8)
        self.file_browse.pack(side="left", padx=(0, 8), pady=8)

        if DND_AVAILABLE:
            try:
                self.file_entry.drop_target_register(DND_FILES)
                self.file_entry.dnd_bind("<<Drop>>", self._on_drop_payload)
            except Exception:
                pass

        enc_frame = ttk.Frame(frame)
        enc_frame.pack(fill="x", **pad)
        self.enc_var = tk.BooleanVar(value=False)
        self.enc_check = ttk.Checkbutton(enc_frame, text="Encrypt with password (XOR)", variable=self.enc_var, command=self._toggle_enc)
        self.enc_check.pack(side="left")
        self.pw_entry = ttk.Entry(enc_frame, show="*")
        self.pw_entry.pack(side="left", padx=(8, 0))
        self.pw_entry.configure(state="disabled")

        self.info_var = tk.StringVar(value="")
        ttk.Label(frame, textvariable=self.info_var, foreground="#333").pack(fill="x", **pad)

        row2 = ttk.Frame(frame)
        row2.pack(fill="x", **pad)
        ttk.Button(row2, text="Check Capacity", command=self._check_capacity).pack(side="left")
        ttk.Button(row2, text="Embed & Save As...", command=self._embed_and_save).pack(side="right")

        self._toggle_mode()

    def _toggle_mode(self):
        if self.mode.get() == "text":
            self.file_frame.forget()
            self.text_frame.pack(fill="both", expand=True, padx=8, pady=6)
        else:
            self.text_frame.forget()
            self.file_frame.pack(fill="x", padx=8, pady=6)

    def _toggle_enc(self):
        self.pw_entry.configure(state=("normal" if self.enc_var.get() else "disabled"))

    def _browse_cover(self):
        path = filedialog.askopenfilename(
            title="Select Cover Image (PNG/BMP)",
            filetypes=[("Images (PNG/BMP)", "*.png;*.bmp")]
        )
        if path:
            self.cover_entry.delete(0, "end")
            self.cover_entry.insert(0, path)

    def _on_drop_cover(self, event):
        path = event.data.strip("{}")
        self.cover_entry.delete(0, "end")
        self.cover_entry.insert(0, path)

    def _browse_payload_file(self):
        path = filedialog.askopenfilename(title="Select File to Hide")
        if path:
            self.file_entry.delete(0, "end")
            self.file_entry.insert(0, path)

    def _on_drop_payload(self, event):
        path = event.data.strip("{}")
        self.file_entry.delete(0, "end")
        self.file_entry.insert(0, path)

    def _check_capacity(self):
        path = self.cover_entry.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showwarning("No Image", "Please select a valid cover image (PNG/BMP).")
            return
        try:
            img = Image.open(path).convert("RGB")
            cap = image_capacity_bytes(img)
            self.info_var.set(f"Image capacity: {cap} bytes (~{cap*8} bits).")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to read image: {e}")

    def _embed_and_save(self):
        cover = self.cover_entry.get().strip()
        if not cover or not os.path.isfile(cover):
            messagebox.showwarning("No Image", "Please select a valid cover image first.")
            return

        is_text = (self.mode.get() == "text")
        password = self.pw_entry.get().strip() if self.enc_var.get() else None

        if is_text:
            msg = self.text_widget.get("1.0", "end").encode("utf-8")
            if not msg.strip():
                messagebox.showwarning("Empty Message", "Please enter some text to embed.")
                return
            name = ""
            data = msg
        else:
            payload_path = self.file_entry.get().strip()
            if not payload_path or not os.path.isfile(payload_path):
                messagebox.showwarning("No File", "Please select a file to embed.")
                return
            name = os.path.basename(payload_path)
            with open(payload_path, "rb") as f:
                data = f.read()

        payload = build_payload(is_text=is_text, name=name, data=data, password=password)

        save_path = filedialog.asksaveasfilename(
            title="Save Stego Image As",
            defaultextension=".png",
            filetypes=[("PNG image", "*.png"), ("Bitmap image", "*.bmp")]
        )
        if not save_path:
            return

        try:
            out = embed_payload_into_image(cover, payload, save_path)
            img = Image.open(cover).convert("RGB")
            cap = image_capacity_bytes(img)
            messagebox.showinfo("Success", f"Data embedded!\nSaved: {out}\nCapacity: {cap} bytes\nPayload size: {len(payload)} bytes")
        except Exception as e:
            messagebox.showerror("Embedding Failed", str(e))

    # ---------- EXTRACT TAB ----------
    def _build_extract_ui(self, frame):
        pad = {"padx": 8, "pady": 6}

        row0 = ttk.Frame(frame)
        row0.pack(fill="x", **pad)
        ttk.Label(row0, text="Stego Image:").pack(side="left")
        self.stego_entry = ttk.Entry(row0)
        self.stego_entry.pack(side="left", fill="x", expand=True, padx=(8, 8))
        ttk.Button(row0, text="Browse...", command=self._browse_stego).pack(side="left")

        if DND_AVAILABLE:
            try:
                self.stego_entry.drop_target_register(DND_FILES)
                self.stego_entry.dnd_bind("<<Drop>>", self._on_drop_stego)
            except Exception:
                pass

        self.out_info_var = tk.StringVar(value="")
        ttk.Label(frame, textvariable=self.out_info_var, foreground="#333").pack(fill="x", **pad)

        self.out_text_frame = ttk.LabelFrame(frame, text="Extracted Text")
        self.out_text = tk.Text(self.out_text_frame, height=16, wrap="word")
        self.out_text.pack(fill="both", expand=True, padx=8, pady=8)

        row2 = ttk.Frame(frame)
        row2.pack(fill="x", **pad)
        ttk.Button(row2, text="Extract", command=self._extract).pack(side="left")

    def _browse_stego(self):
        path = filedialog.askopenfilename(
            title="Select Stego Image",
            filetypes=[("Images (PNG/BMP)", "*.png;*.bmp")]
        )
        if path:
            self.stego_entry.delete(0, "end")
            self.stego_entry.insert(0, path)

    def _on_drop_stego(self, event):
        path = event.data.strip("{}")
        self.stego_entry.delete(0, "end")
        self.stego_entry.insert(0, path)

    def _extract(self):
        stego = self.stego_entry.get().strip()
        if not stego or not os.path.isfile(stego):
            messagebox.showwarning("No Image", "Please select the stego image.")
            return
        try:
            payload = extract_payload_from_image(stego)

            def ask_pw():
                return simpledialog.askstring("Password Required", "Enter password to decrypt:", show="*")

            result = parse_payload(payload, password_cb=ask_pw)
            if result["is_text"]:
                text = result["data"].decode("utf-8", errors="replace")
                self.out_text_frame.pack(fill="both", expand=True, padx=8, pady=6)
                self.out_text.delete("1.0", "end")
                self.out_text.insert("1.0", text)
                self.out_info_var.set(f"Extracted TEXT. Encrypted: {result['encrypted']}")
            else:
                default_name = result["name"] or "extracted_payload.bin"
                save_to = filedialog.asksaveasfilename(
                    title="Save Extracted File As",
                    initialfile=default_name
                )
                if not save_to:
                    return
                with open(save_to, "wb") as f:
                    f.write(result["data"])
                self.out_text_frame.forget()
                self.out_info_var.set(f"Extracted FILE saved to:\n{save_to}\nEncrypted: {result['encrypted']}")
                messagebox.showinfo("Saved", f"File written to:\n{save_to}")

        except Exception as e:
            messagebox.showerror("Extraction Failed", str(e))


def main():
    if DND_AVAILABLE and TkinterDnD is not None:
        root = TkinterDnD.Tk()
    else:
        root = tk.Tk()

    try:
        style = ttk.Style(root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass

    app = StegApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
