import os
from functools import wraps

import mysql.connector
from dotenv import load_dotenv
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

load_dotenv()

# Membuat aplikasi Flask yang menangani halaman dan permintaan dari browser.
app = Flask(__name__)

# Kunci ini dipakai Flask untuk mengamankan data session di browser.
app.secret_key = os.getenv("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("FLASK_SECRET_KEY belum diatur di file .env")


# =========================
# KONEKSI DATABASE
# =========================
def get_db_connection():
    """Membuka koneksi MySQL menggunakan pengaturan dari file .env.

    Nilai bawaan digunakan jika host, username, atau nama database tidak
    tersedia di file .env. Password tidak memiliki nilai bawaan yang aman,
    sehingga biasanya harus diatur melalui MYSQL_PASSWORD.
    """
    return mysql.connector.connect(
        host=os.getenv("MYSQL_HOST", "localhost"),
        user=os.getenv("MYSQL_USER", "root"),
        password=os.getenv("MYSQL_PASSWORD", ""),
        database=os.getenv(
            "MYSQL_DATABASE", "dbperpustakaan"
        )
    )


# =========================
# MEMBUAT ADMIN AWAL
# =========================
def init_admin():
    """Memastikan akun admin awal tersedia sebelum aplikasi digunakan.

    Username dan password dibaca dari file .env. Fungsi hanya menambahkan
    akun jika username tersebut belum ditemukan, sehingga pemanggilan
    berulang tidak membuat akun duplikat.
    """
    username = os.getenv("ADMIN_USERNAME", "admin")
    password = os.getenv("ADMIN_PASSWORD")

    if not password:
        raise RuntimeError("ADMIN_PASSWORD belum diatur di .env")

    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT DATABASE()")
    print("Database aktif:", cur.fetchone()[0])

    try:
        cur.execute(
            "SELECT id FROM admin WHERE username = %s",
            (username,)
        )
        existing_admin = cur.fetchone()

        if existing_admin is None:
            # Simpan password dalam bentuk hash, bukan password aslinya.
            password_hash = generate_password_hash(password)

            cur.execute(
                """
                INSERT INTO admin (username, password)
                VALUES (%s, %s)
                """,
                (username, password_hash)
            )
            # Perubahan baru dikirim dan disimpan secara permanen di database.
            conn.commit()
    finally:
        # Tutup cursor dan koneksi baik operasi berhasil maupun gagal.
        cur.close()
        conn.close()


# =========================
# PELINDUNG SESSION
# =========================
def login_required(route_function):
    """Mencegah pengguna yang belum login membuka halaman khusus admin.

    Decorator ini memeriksa apakah ID admin tersimpan di session. Jika belum,
    pengguna diarahkan ke halaman login; jika sudah, fungsi route dijalankan.
    """
    @wraps(route_function)
    def wrapper(*args, **kwargs):
        if "admin_id" not in session:
            flash("Silakan login terlebih dahulu.", "warning")
            return redirect(url_for("login"))

        # Jika sesi admin tersedia, lanjutkan ke halaman yang diminta.
        return route_function(*args, **kwargs)

    return wrapper


# =========================
# LOGIN
# =========================
@app.route("/login", methods=["GET", "POST"])
def login():
    """Menampilkan formulir login atau memeriksa kredensial yang dikirim.

    Jika username dan password cocok, identitas admin disimpan di session
    agar dapat digunakan untuk mengenali login pada permintaan berikutnya.
    """
    if "admin_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        # Ambil data dari formulir; hapus spasi pinggir pada username.
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)

        try:
            # Parameter %s memisahkan data pengguna dari perintah SQL.
            cur.execute(
                "SELECT id, username, password FROM admin "
                "WHERE username = %s",
                (username,)
            )
            admin = cur.fetchone()
        finally:
            cur.close()
            conn.close()

        if admin and (check_password_hash(admin["password"], password) or admin["password"] == password):
            # Password cocok; simpan identitas admin di session.
        
            # Bersihkan session lama sebelum menyimpan identitas admin.
            session.clear()
            session["admin_id"] = admin["id"]
            session["username"] = admin["username"]

            return redirect(url_for("dashboard"))

        # Pesan yang ditampilkan sama untuk username dan password yang salah.
        flash("Username atau password salah.", "danger")

    return render_template("login.html")


# =========================
# REGISTER ADMIN
# =========================
@app.route("/register", methods=["GET", "POST"])
def register():
    """Menampilkan formulir pendaftaran atau menyimpan admin baru.

    Pendaftaran menerima permintaan GET untuk menampilkan formulir dan POST
    untuk memvalidasi isian lalu membuat akun di database.
    """
    if "admin_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        # Baca data yang dikirim formulir; username dirapikan dari spasi pinggir.
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        konfirmasi_password = request.form.get(
            "konfirmasi_password", ""
        )

        # Tolak isian wajib yang kosong sebelum mengakses database.
        if not username or not password:
            flash("Username dan password wajib diisi.", "danger")
            return render_template("register.html")

        # Aturan sederhana agar password tidak terlalu pendek.
        if len(password) < 8:
            flash("Password minimal 8 karakter.", "danger")
            return render_template("register.html")

        # Pastikan pengguna mengetik password yang sama pada kedua kolom.
        if password != konfirmasi_password:
            flash("Konfirmasi password tidak cocok.", "danger")
            return render_template("register.html")

        conn = get_db_connection()
        cur = conn.cursor()

        try:
            # Username harus unik agar setiap akun dapat dibedakan.
            cur.execute(
                "SELECT id FROM admin WHERE username = %s",
                (username,)
            )
            if cur.fetchone() is not None:
                flash("Username sudah digunakan.", "danger")
                return render_template("register.html")

            # Password di-hash sebelum disimpan, sama seperti admin awal.
            password_hash = generate_password_hash(password)
            cur.execute(
                """
                INSERT INTO admin (username, password)
                VALUES (%s, %s)
                """,
                (username, password_hash)
            )
            conn.commit()
        finally:
            # Lepaskan resource database meski query mengalami masalah.
            cur.close()
            conn.close()

        flash("Akun admin berhasil dibuat. Silakan login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

# =========================
# REGISTER USER
# =========================
@app.route("/user/register", methods=["GET", "POST"])
def register_user():
    if "user_id" in session:
        return redirect(url_for("dashboard_user"))

    if request.method == "POST":
        nama = request.form.get("nama", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        konfirmasi = request.form.get("konfirmasi_password", "")

        if not nama or not username or not password:
            flash("Semua kolom wajib diisi.", "danger")
            return render_template("user_register.html")

        if len(password) < 8:
            flash("Password minimal 8 karakter.", "danger")
            return render_template("user_register.html")

        if password != konfirmasi:
            flash("Konfirmasi password tidak cocok.", "danger")
            return render_template("user_register.html")

        conn = get_db_connection()
        cur = conn.cursor()

        try:
            cur.execute(
                "SELECT id FROM users WHERE username = %s",
                (username,)
            )

            if cur.fetchone():
                flash("Username sudah digunakan.", "danger")
                return render_template("user_register.html")

            password_hash = generate_password_hash(password)

            cur.execute(
                """
                INSERT INTO users (nama, username, password)
                VALUES (%s, %s, %s)
                """,
                (nama, username, password_hash)
            )
            conn.commit()

        finally:
            cur.close()
            conn.close()

        flash("Pendaftaran berhasil. Silakan login.", "success")
        return redirect(url_for("login_user"))

    return render_template("user_register.html")


# =========================
# LOGIN USER
# =========================

@app.route("/user/login", methods=["GET", "POST"])
def login_user():
    if "user_id" in session:
        return redirect(url_for("dashboard_user"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)

        try:
            cur.execute(
            """
            SELECT id, username, password
            FROM users
            WHERE username = %s
            """,
            (username,)
        )
            users = cur.fetchone()

        finally:
            cur.close()
            conn.close()

        if users and (check_password_hash(users["password"], password) or users["password"] == password):
                    # Password cocok; simpan identitas user di session.

            # Bersihkan session lama sebelum menyimpan identitas admin.
            session.clear()
            session["user_id"] = users["id"]
            session["username"] = users["username"]
            session["nama_user"] = users["username"]
            session["role"] = "user"

        return redirect(url_for("dashboard_user"))

        flash("Username atau password salah.", "danger")

    return render_template("user_login.html")

# =========================
# DASHBOARD USER
# =========================
@app.route("/user/dashboard")
def dashboard_user():
    if "user_id" not in session or session.get("role") != "user":
        flash("Silakan login sebagai user terlebih dahulu.", "warning")
        return redirect(url_for("login_user"))

    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)

    try:
        cur.execute("""
            SELECT id, judul, penulis, penerbit, tahun_terbit, stok
            FROM buku
            ORDER BY judul ASC
        """)
        daftar_buku = cur.fetchall()

    finally:
        cur.close()
        conn.close()

    return render_template(
        "user_dashboard.html",
        daftar_buku=daftar_buku,
        nama_user=session.get("username"),
        user_id=session.get("user_id")
    )
# =========================
# MENU PEMINJAMAN BUKU
# =========================
@app.route("/user/peminjaman", methods=["GET", "POST"])
def peminjaman_user():

    # Pastikan pengguna sudah login sebagai user.
    if "user_id" not in session or session.get("role") != "user":
        flash("Silakan login sebagai user terlebih dahulu.", "warning")
        return redirect(url_for("login_user"))

    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)

    try:
        # Memproses pengajuan peminjaman buku.
        if request.method == "POST":
            buku_id = request.form.get("buku_id", "")

            if not buku_id.isdigit():
                flash("Buku yang dipilih tidak valid.", "danger")
                return redirect(url_for("peminjaman_user"))

            # Pastikan buku ada dan stoknya masih tersedia.
            cur.execute(
                "SELECT id, judul, stok FROM buku WHERE id = %s",
                (int(buku_id),)
            )
            buku = cur.fetchone()

            if buku is None:
                flash("Buku tidak ditemukan.", "danger")

            elif buku["stok"] <= 0:
                flash("Stok buku sedang habis.", "warning")

            else:
                # Cegah user mengajukan buku yang sama
                # ketika pengajuannya masih menunggu atau disetujui.
                cur.execute(
                    """
                    SELECT id
                    FROM peminjaman
                    WHERE user_id = %s
                      AND buku_id = %s
                      AND status IN ('Menunggu', 'Disetujui')
                    """,
                    (session["user_id"], int(buku_id))
                )

                if cur.fetchone():
                    flash(
                        "Kamu masih memiliki pengajuan aktif untuk buku ini.",
                        "warning"
                    )
                else:
                    cur.execute(
                        """
                        INSERT INTO peminjaman (user_id, buku_id)
                        VALUES (%s, %s)
                        """,
                        (session["user_id"], int(buku_id))
                    )
                    conn.commit()
                    flash(
                        "Pengajuan peminjaman berhasil dikirim.",
                        "success"
                    )

            return redirect(url_for("peminjaman_user"))

        # Ambil buku yang masih tersedia.
        cur.execute(
            """
            SELECT id, judul, penulis, penerbit, tahun_terbit, stok
            FROM buku
            WHERE stok > 0
            ORDER BY judul ASC
            """
        )
        daftar_buku = cur.fetchall()

        # Ambil riwayat pengajuan milik user yang sedang login.
        cur.execute(
            """
            SELECT p.id, b.judul, p.tanggal_pengajuan, p.status
            FROM peminjaman p
            JOIN buku b ON p.buku_id = b.id
            WHERE p.user_id = %s
            ORDER BY p.id DESC
            """,
            (session["user_id"],)
        )
        riwayat = cur.fetchall()

    finally:
        cur.close()
        conn.close()

    return render_template(
        "peminjaman.html",
        daftar_buku=daftar_buku,
        riwayat=riwayat,
        nama_user=session.get("nama_user", session.get("username"))
    )

# =========================
# DASHBOARD
# =========================
@app.route("/dashboard")
@login_required
def dashboard():
    """Menghitung jumlah jenis buku dan total stok untuk dashboard.

    Cursor dictionary membuat hasil query dapat dibaca menggunakan nama kolom.
    COALESCE mengubah hasil jumlah stok yang kosong menjadi angka nol.
    """
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)

    try:
        # COUNT menghitung jumlah baris, yaitu jumlah jenis/judul buku.
        cur.execute("SELECT COUNT(*) AS total FROM buku")
        total_buku = cur.fetchone()["total"]

        # SUM menjumlahkan stok semua buku; hasil kosong diganti dengan nol.
        cur.execute("SELECT COALESCE(SUM(stok), 0) AS total FROM buku")
        total_stok = cur.fetchone()["total"]
    finally:
        # Setiap query sudah selesai; tutup cursor dan koneksi database.
        cur.close()
        conn.close()

    # Kirim hasil perhitungan ke template agar dapat ditampilkan.
    return render_template(
        "dashboard.html",
        total_buku=total_buku,
        total_stok=total_stok
    )


# =========================
# DAFTAR BUKU
# =========================
@app.route("/buku")
@login_required
def daftar_buku():
    """Mengambil seluruh buku, diurutkan dari ID terbaru ke yang terlama."""
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)

    try:
        # Ambil semua kolom buku, lalu urutkan berdasarkan ID secara menurun.
        cur.execute("SELECT * FROM buku ORDER BY id DESC")
        daftar = cur.fetchall()
    finally:
        # Ambil semua baris terlebih dahulu, kemudian lepaskan resource DB.
        cur.close()
        conn.close()

    # Template menerima daftar hasil query untuk ditampilkan sebagai tabel.
    return render_template("buku.html", daftar=daftar)


# =========================
# TAMBAH BUKU
# =========================
@app.route("/buku/tambah", methods=["GET", "POST"])
@login_required
def tambah_buku():
    """Menampilkan formulir buku baru atau menyimpan isian yang valid.

    Nilai teks dirapikan dari spasi pinggir. Tahun dan stok harus berupa
    bilangan bulat, semua kolom teks wajib diisi, dan stok tidak boleh negatif.
    """
    if request.method == "POST":
        judul = request.form.get("judul", "").strip()
        penulis = request.form.get("penulis", "").strip()
        penerbit = request.form.get("penerbit", "").strip()

        try:
            # Form mengirim teks, jadi tahun dan stok perlu diubah menjadi angka.
            tahun = int(request.form.get("tahun_terbit", ""))
            stok = int(request.form.get("stok", ""))

            if not 1901 <= tahun <= 2155 or stok < 0:
                raise ValueError

            # Judul, penulis, dan penerbit juga wajib memiliki isi.
            if not judul or not penulis or not penerbit:
                raise ValueError

        except ValueError:
            # Kembalikan formulir dengan pesan jika angka atau isian tidak valid.
            flash("Periksa kembali data buku yang dimasukkan.", "danger")
            return render_template(
                "form_buku.html",
                buku=None,
                tahun_sekarang=2026
            )

        conn = get_db_connection()
        cur = conn.cursor()

        try:
            # Simpan data menggunakan parameter query, bukan menyambung teks SQL.
            cur.execute(
                """
                INSERT INTO buku
                    (judul, penulis, penerbit, tahun_terbit, stok)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (judul, penulis, penerbit, tahun, stok)
            )
            conn.commit()
        finally:
            # Tutup resource setelah operasi penyimpanan selesai.
            cur.close()
            conn.close()

        flash("Buku berhasil ditambahkan.", "success")
        return redirect(url_for("daftar_buku"))

    return render_template(
        "form_buku.html",
        buku=None,
        tahun_sekarang=2026
    )


# =========================
# EDIT BUKU
# =========================
@app.route("/buku/edit/<int:id>", methods=["GET", "POST"])
@login_required
def edit_buku(id):
    """Menampilkan formulir edit atau menyimpan perubahan untuk satu buku.

    ID buku berasal dari bagian URL. Jika data tidak ditemukan, pengguna
    dikembalikan ke daftar; jika ditemukan, formulir dapat ditampilkan atau
    perubahan dari permintaan POST divalidasi dan disimpan.
    """
    conn = get_db_connection()
    cur = conn.cursor(dictionary=True)

    try:
        # Parameter query memastikan pencarian menggunakan ID dari URL.
        cur.execute("SELECT * FROM buku WHERE id = %s", (id,))
        buku = cur.fetchone()

        if buku is None:
            flash("Buku tidak ditemukan.", "warning")
            return redirect(url_for("daftar_buku"))

        if request.method == "POST":
            # Ambil nilai terbaru dari formulir edit.
            judul = request.form.get("judul", "").strip()
            penulis = request.form.get("penulis", "").strip()
            penerbit = request.form.get("penerbit", "").strip()

            try:
                tahun = int(request.form.get("tahun_terbit", ""))
                stok = int(request.form.get("stok", ""))

                if (
                    not judul or not penulis or not penerbit
                    or not 1901 <= tahun <= 2155
                    or stok < 0
                ):
                    raise ValueError

            except ValueError:
                # Pertahankan data lama di formulir agar pengguna dapat mencoba lagi.
                flash("Periksa kembali data buku.", "danger")
                return render_template(
                    "form_buku.html",
                    buku=buku,
                    tahun_sekarang=2026
                )

            cur.execute(
                """
                UPDATE buku
                SET judul = %s, penulis = %s, penerbit = %s,
                    tahun_terbit = %s, stok = %s
                WHERE id = %s
                """,
                (judul, penulis, penerbit, tahun, stok, id)
            )
            conn.commit()

            flash("Data buku berhasil diperbarui.", "success")
            return redirect(url_for("daftar_buku"))

        return render_template(
            "form_buku.html",
            buku=buku,
            tahun_sekarang=2026
        )
    finally:
        # Jalur keluar apa pun akan tetap menutup cursor dan koneksi.
        cur.close()
        conn.close()


# =========================
# HAPUS BUKU
# =========================
@app.route("/buku/hapus/<int:id>", methods=["POST"])
@login_required
def hapus_buku(id):
    """Menghapus satu buku berdasarkan ID dan melaporkan hasilnya.

    Penghapusan hanya menerima POST, sehingga tidak dijalankan hanya dengan
    membuka tautan GET secara tidak sengaja.
    """
    conn = get_db_connection()
    cur = conn.cursor()

    try:
        # Hapus baris yang ID-nya sama dengan ID dari alamat halaman.
        cur.execute("DELETE FROM buku WHERE id = %s", (id,))
        conn.commit()

        # rowcount bernilai benar jika query menghapus baris yang ditemukan.
        if cur.rowcount:
            flash("Buku berhasil dihapus.", "success")
        else:
            flash("Buku tidak ditemukan.", "warning")
    finally:
        # Selalu tutup resource database, termasuk jika query gagal.
        cur.close()
        conn.close()

    # Setelah penghapusan, kembali ke daftar buku.
    return redirect(url_for("daftar_buku"))

# =========================
# LOGOUT
# =========================
@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    flash("Kamu berhasil logout.", "success")
    return redirect(url_for("index"))


# =========================
# HALAMAN INDEX
# =========================
@app.route("/")
@app.route("/index")
def index():
    return render_template("index.html")

# =========================
# JALANKAN APLIKASI
# =========================
if __name__ == "__main__":
    # Bagian ini hanya berjalan jika app.py dijalankan langsung.
    # Pastikan akun admin awal tersedia sebelum server menerima permintaan.
    init_admin()
    # Jalankan server Flask untuk pengembangan lokal.
    app.run(debug=True)