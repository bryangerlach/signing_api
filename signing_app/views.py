import hmac
import io
import logging
import os
import subprocess
import tempfile
import threading
import zipfile
from django.http import FileResponse, HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt

from signing_api import settings

logger = logging.getLogger(__name__)

# Mutex to ensure only ONE signtool command interacts with the USB token at a time
SIGNING_LOCK = threading.Lock()

# Supported extensions that signtool can process
PE_EXTENSIONS = {".exe", ".dll", ".sys"}
MSI_EXTENSIONS = {".msi"}
SIGNABLE_EXTENSIONS = PE_EXTENSIONS | MSI_EXTENSIONS

# Magic numbers
MZ_MAGIC = b"MZ"
OLE_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"

# Timestamp servers to try in sequence if one times out
TIMESTAMP_SERVERS = [
    "http://timestamp.sectigo.com",
    "http://timestamp.digicert.com",
    "http://rfc3161timestamp.globalsign.com/advanced",
]


def health_check(request):
    return JsonResponse({"status": "ok"})


def is_signable_file(file_path):
    """Verifies file extensions and validates corresponding magic header bytes."""
    _, ext = os.path.splitext(file_path.lower())
    if ext not in SIGNABLE_EXTENSIONS:
        return False

    try:
        with open(file_path, "rb") as f:
            if ext in PE_EXTENSIONS:
                return f.read(2) == MZ_MAGIC
            elif ext in MSI_EXTENSIONS:
                return f.read(8) == OLE_MAGIC
    except OSError:
        return False

    return False


def run_signtool_with_retries(file_path):
    """Runs signtool with timestamp server fallbacks and retry logic."""
    for ts_url in TIMESTAMP_SERVERS:
        command = [
            "signtool",
            "sign",
            "/f", settings.CER_FILE_PATH,
            "/csp", "eToken Base Cryptographic Provider",
            "/k", settings.TOKEN_PASSWD,
            "/tr", ts_url,
            "/td", "sha256",
            "/fd", "sha256",
            file_path,
        ]

        try:
            subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=True,
                timeout=45,
            )
            logger.info("Successfully signed %s using %s", os.path.basename(file_path), ts_url)
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as err:
            stderr = getattr(err, "stderr", str(err))
            logger.warning("Signtool failed with %s: %s", ts_url, stderr)

    return False


@csrf_exempt
def sign_files(request):
    if request.method != "POST":
        return HttpResponse("Method Not Allowed", status=405)

    # API Key Authentication
    api_key = request.headers.get("X-API-KEY", "")
    if not hmac.compare_digest(api_key, getattr(settings, "API_KEY", "")):
        return HttpResponse("Unauthorized", status=401)

    # File Validation
    if "file" not in request.FILES:
        return HttpResponse("Missing 'file' in multipart upload", status=400)

    uploaded_zip = request.FILES["file"]

    try:
        with tempfile.TemporaryDirectory() as tempdir:
            try:
                with zipfile.ZipFile(uploaded_zip, "r") as zip_ref:
                    for member in zip_ref.namelist():
                        target_path = os.path.abspath(os.path.join(tempdir, member))
                        if not target_path.startswith(os.path.abspath(tempdir)):
                            return HttpResponse("Malformed ZIP archive path traversal", status=400)
                    zip_ref.extractall(tempdir)
            except zipfile.BadZipFile:
                return HttpResponse("Invalid ZIP archive", status=400)

            # Sign each file while locking token access
            with SIGNING_LOCK:
                for root, _, files in os.walk(tempdir):
                    for file_name in files:
                        full_path = os.path.join(root, file_name)
                        
                        if is_signable_file(full_path):
                            success = run_signtool_with_retries(full_path)
                            if not success:
                                return HttpResponse(
                                    f"Code signing failed for: {file_name}",
                                    status=500,
                                )

            # Build ZIP in memory for sending back
            in_memory_zip = io.BytesIO()
            with zipfile.ZipFile(in_memory_zip, "w", zipfile.ZIP_DEFLATED) as zip_out:
                for root, _, files in os.walk(tempdir):
                    for file_name in files:
                        full_path = os.path.join(root, file_name)
                        relative_path = os.path.relpath(full_path, tempdir)
                        zip_out.write(full_path, arcname=relative_path)

            in_memory_zip.seek(0)
            return FileResponse(
                in_memory_zip,
                content_type="application/zip",
                as_attachment=True,
                filename="signed_files.zip",
            )

    except Exception as exc:
        logger.exception("Unexpected error processing signing payload: %s", exc)
        return HttpResponse("Internal server error processing payload", status=500)