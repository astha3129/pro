"""
qr_utils.py
-----------
QR Code Generation Module + QR Code Scanning Module.

Generation uses the `qrcode` library to render the encrypted payload
(a plain base64 string, produced by crypto_utils.encrypt_text) into a
PNG image via Pillow.

Scanning reads an image file from disk and decodes any QR code found in it.
`pyzbar` (ZBar bindings) is used as the primary decoder because it is the
library named in the project's tech stack. If pyzbar / its native
`libzbar` dependency is not available on the machine, we transparently
fall back to OpenCV's built-in QRCodeDetector so the app still works.
"""

import os
import qrcode
import cv2

try:
    from pyzbar.pyzbar import decode as _zbar_decode
    _HAS_PYZBAR = True
except (ImportError, OSError):
    # OSError covers "libzbar not found" on systems missing the native lib
    _HAS_PYZBAR = False


def generate_qr_image(payload: str, output_path: str) -> str:
    """
    Render `payload` (a string) into a QR code PNG saved at output_path.
    Returns the output_path for convenience.
    """
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    qr = qrcode.QRCode(
        version=None,                       # auto-size to fit the data
        error_correction=qrcode.constants.ERROR_CORRECT_H,  # high redundancy
        box_size=10,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    img.save(output_path)
    return output_path


def read_qr_image(image_path: str) -> str:
    """
    Decode the QR code contained in the image at image_path and return its
    text content. Raises ValueError if the file is missing, unreadable, or
    contains no detectable QR code.
    """
    if not os.path.isfile(image_path):
        raise ValueError(f"File not found: {image_path}")

    image = cv2.imread(image_path)
    if image is None:
        raise ValueError("Could not read the selected file as an image.")

    if _HAS_PYZBAR:
        results = _zbar_decode(image)
        if results:
            return results[0].data.decode("utf-8")
        # fall through to OpenCV if pyzbar found nothing (rare edge cases)

    detector = cv2.QRCodeDetector()
    data, points, _ = detector.detectAndDecode(image)
    if data:
        return data

    raise ValueError("No QR code could be detected in that image.")
