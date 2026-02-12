
from flask import Flask, render_template, request, redirect, send_file, session
import pyotp, qrcode, io, base64, bcrypt, hashlib, os,tempfile
from crypto import encrypt, decrypt


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VAULT_DIR = os.path.join(BASE_DIR, "vault_storage")

os.makedirs(VAULT_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = "vaultx_secret"

password_hash = bcrypt.hashpw(b"StrongPassword123", bcrypt.gensalt())
SECRET = pyotp.random_base32()

@app.route("/", methods=["GET","POST"])
def login():
    if request.method == "POST":
        if bcrypt.checkpw(request.form["password"].encode(), password_hash):
            session["device"] = hashlib.sha256(request.remote_addr.encode()).hexdigest()
            return redirect("/qrcode")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/qrcode")
def qr():
    uri = pyotp.totp.TOTP(SECRET).provisioning_uri("VaultXUser", issuer_name="VaultX")
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf)
    qr_b64 = base64.b64encode(buf.getvalue()).decode()
    return render_template("qrcode.html", qr=qr_b64)

@app.route("/verify", methods=["POST"])
def verify():
    totp = pyotp.TOTP(SECRET)
    if totp.verify(request.form["otp"]):
        session["auth"] = True
        return redirect("/vault")
    return "OTP Invalid"

@app.route("/vault", methods=["GET","POST"])
def vault():
    if not session.get("auth"):
        return redirect("/")
    if request.method == "POST":
        file = request.files["file"]
        data = encrypt(file.read())
        with open(f"vault_storage/{file.filename}.enc", "wb") as f:
            f.write(data)
    files = os.listdir("vault_storage")
    return render_template("vault.html", files=files)

@app.route("/download/<filename>")
def download(filename):
    if not session.get("auth"):
        return redirect("/")

    encrypted_path = os.path.join(VAULT_DIR, filename)

   
    with open(encrypted_path, "rb") as f:
        encrypted_data = f.read()

   
    decrypted_data = decrypt(encrypted_data)

   
    original_name = filename.replace(".enc", "")

    
    temp_file = tempfile.NamedTemporaryFile(delete=False)
    temp_file.write(decrypted_data)
    temp_file.close()

    return send_file(
        temp_file.name,
        as_attachment=True,
        download_name=original_name
    )


app.run(debug=True)
