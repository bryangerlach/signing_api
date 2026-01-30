from django.http import HttpResponse, JsonResponse
import os
import subprocess
import tempfile
import zipfile

from signing_api import settings

def health_check(request):
    return JsonResponse({"status": "ok"})

def sign_files(request):
    if request.method == 'POST':
        # 1. API Key Authentication
        try:
            api_key = request.headers.get('X-API-KEY') 
            if api_key != settings.API_KEY:
                return HttpResponse("Invalid API Key", status=401) 
        except KeyError:
            return HttpResponse("Missing API Key", status=401)

        # 2. File Handling 
        zip_file = request.FILES['file'] 
        
        # Create a temporary directory to extract the files
        with tempfile.TemporaryDirectory() as tempdir:
            # Extract the ZIP file
            with zipfile.ZipFile(zip_file, 'r') as zip_ref:
                zip_ref.extractall(tempdir)

            # 3. Sign Files
            for file_name in os.listdir(tempdir):
                file_path = os.path.join(tempdir, file_name)
                try:
                    command = [
                        "signtool",
                        "sign",
                        '/f', settings.CER_FILE_PATH,
                        '/csp', 'eToken Base Cryptographic Provider',
                        '/k', settings.TOKEN_PASSWD,
                        '/tr', 'http://timestamp.sectigo.com',
                        '/td', 'sha256',
                        '/fd', 'sha256',
                        file_path
                    ]
                    subprocess.run(command, check=True)
                except subprocess.CalledProcessError as e:
                    return HttpResponse(f"Error signing {file_name}: {e}", status=500)

            # 4. Return Signed Files (as ZIP archive)
            zip_file_path = 'signed_files.zip' 
            with zipfile.ZipFile(zip_file_path, 'w') as zip_obj:
                for file_name in os.listdir(tempdir):
                    filepath = os.path.join(tempdir, file_name)
                    zip_obj.write(filepath, arcname=os.path.basename(filepath))

            response = HttpResponse(open(zip_file_path, 'rb'), content_type='application/zip')
            response['Content-Disposition'] = 'attachment; filename="signed_files.zip"'
            return response

    return HttpResponse("Invalid request method", status=405)