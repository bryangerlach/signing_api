This is a small server that you can use with github actions, or similar means, to sign code remotely. It basically accepts a .zip file of unzigned files, signs them, then sends them back as a .zip file. 


## setup

Create a .env file with the following variables:

```
SECRET_KEY="example_django_secret_key_982foinasodjf08"
CSRF_TRUSTED_ORIGINS="http://localhost https://example.com"
API_KEY="example_api_key_234908jfskjdf0af092093FF"
CER_FILE_PATH="c:\\path\\to\\usbtoken.cer"
TOKEN_PASSWD="[{{xxxxxxxxxxxxxxx}}]=Sectigo_xxxxxxxxxxxxxx"
```

Make a post to the server with a .zip file containing the files you need signed, and the api key that is set in your .env file. You will receive a .zip back. Example using curl:

```
curl -X POST -F "file=@./unsigned_files.zip" \
              -H "X-API-KEY: example_api_key_234908jfskjdf0af092093FF" \
              -m 900 \
              "https://example.com/sign/" -o ./signed_files.zip
```
