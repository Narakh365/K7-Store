import os, sqlite3, secrets, time
from functools import wraps
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "k7_cafe.sqlite3")
UPLOAD_DIR = os.path.join(BASE, "static", "uploads")
ALLOWED = {"png", "jpg", "jpeg", "webp"}
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS menu(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, category TEXT NOT NULL,
            description TEXT DEFAULT '', price REAL NOT NULL, image TEXT DEFAULT '',
            available INTEGER DEFAULT 1)""")
        c.execute("""CREATE TABLE IF NOT EXISTS orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ticket TEXT UNIQUE NOT NULL,
            order_type TEXT NOT NULL, customer_name TEXT DEFAULT '', phone TEXT DEFAULT '',
            table_no TEXT DEFAULT '', address TEXT DEFAULT '', payment TEXT NOT NULL,
            currency TEXT NOT NULL, note TEXT DEFAULT '', items_json TEXT NOT NULL,
            total REAL NOT NULL, status TEXT DEFAULT 'Received', created_at TEXT NOT NULL)""")
        count = c.execute("SELECT COUNT(*) FROM menu").fetchone()[0]
        if count == 0:
            demo = [
                ("Classic Burger","Food","Beef patty, lettuce and house sauce.",4.50,""),
                ("Chicken Rice","Food","Grilled chicken served with rice.",3.50,""),
                ("French Fries","Food","Golden crispy fries.",2.00,""),
                ("Iced Latte","Coffee","Espresso with chilled milk.",2.75,""),
                ("Cappuccino","Coffee","Espresso with steamed milk foam.",2.50,""),
                ("Fresh Lemon Tea","Drinks","Refreshing lemon tea.",1.75,""),
                ("Mango Smoothie","Drinks","Fresh mango blended smoothly.",2.50,""),
                ("Beer","Beer","Chilled beer. Please drink responsibly.",2.00,"")
            ]
            c.executemany("INSERT INTO menu(name,category,description,price,image) VALUES(?,?,?,?,?)", demo)
        c.commit()

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return jsonify({"error":"Admin login required"}), 401
        return fn(*args, **kwargs)
    return wrapped

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/api/menu")
def get_menu():
    with db() as c:
        rows = c.execute("SELECT * FROM menu WHERE available=1 ORDER BY category,name").fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/orders")
def create_order():
    data = request.get_json(silent=True) or {}
    items = data.get("items") or []
    order_type = data.get("orderType")
    payment = data.get("payment")
    currency = data.get("currency")
    if order_type not in ("Dine-in","Takeaway","Delivery") or payment not in ("Cash","ABA QR") or currency not in ("USD","KHR"):
        return jsonify({"error":"Please check order type, payment and currency."}), 400
    if not items:
        return jsonify({"error":"Your cart is empty."}), 400
    if order_type == "Dine-in" and not str(data.get("tableNo","")).strip():
        return jsonify({"error":"Table number is required for dine-in."}), 400
    if order_type == "Delivery" and not all(str(data.get(k,"")).strip() for k in ("name","phone","address")):
        return jsonify({"error":"Name, phone and delivery address are required."}), 400
    clean, total = [], 0.0
    with db() as c:
        for row in items:
            try:
                menu_id, qty = int(row.get("id")), int(row.get("qty"))
            except Exception:
                return jsonify({"error":"Invalid cart item."}), 400
            if qty < 1 or qty > 99: return jsonify({"error":"Invalid quantity."}), 400
            item = c.execute("SELECT id,name,price FROM menu WHERE id=? AND available=1",(menu_id,)).fetchone()
            if not item: return jsonify({"error":"A menu item is no longer available."}), 400
            line = round(float(item["price"]) * qty, 2)
            total += line
            clean.append({"id":item["id"],"name":item["name"],"qty":qty,"price":float(item["price"])})
        ticket = "K7-" + time.strftime("%y%m%d") + "-" + secrets.token_hex(3).upper()
        from datetime import datetime
        cur = c.execute("""INSERT INTO orders(ticket,order_type,customer_name,phone,table_no,address,payment,currency,note,items_json,total,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ticket,order_type,data.get("name","") if order_type=="Delivery" else "",
             data.get("phone","") if order_type=="Delivery" else "",
             data.get("tableNo","") if order_type=="Dine-in" else "",
             data.get("address","") if order_type=="Delivery" else "",payment,currency,
             data.get("note",""),json.dumps(clean),round(total,2),datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        c.commit()
    return jsonify({"ticket":ticket,"total":round(total,2),"status":"Received"}), 201

@app.get("/api/orders/<ticket>")
def track_order(ticket):
    with db() as c:
        row = c.execute("SELECT ticket,order_type,customer_name,table_no,payment,currency,items_json,total,status,created_at FROM orders WHERE ticket=?",(ticket.upper(),)).fetchone()
    if not row: return jsonify({"error":"Order not found. Check your ticket number."}), 404
    out = dict(row); out["items"] = json.loads(out.pop("items_json"))
    return jsonify(out)

@app.post("/api/admin/login")
def admin_login():
    data = request.get_json(silent=True) or {}
    password = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
    # Use a constant-time comparison for the simple environment-configured password.
    import hmac
    if hmac.compare_digest(str(data.get("password","")), password):
        session["admin"] = True
        return jsonify({"ok":True})
    return jsonify({"error":"Incorrect password."}), 401

@app.post("/api/admin/logout")
def admin_logout():
    session.clear()
    return jsonify({"ok":True})

@app.get("/api/admin/orders")
@admin_required
def admin_orders():
    with db() as c:
        rows = c.execute("SELECT * FROM orders ORDER BY id DESC LIMIT 300").fetchall()
    result=[]
    for r in rows:
        x=dict(r); x["items"]=json.loads(x.pop("items_json")); result.append(x)
    return jsonify(result)

@app.patch("/api/admin/orders/<ticket>")
@admin_required
def update_order(ticket):
    status=(request.get_json(silent=True) or {}).get("status")
    if status not in ("Received","Preparing","Ready","Completed","Cancelled"):
        return jsonify({"error":"Invalid status."}),400
    with db() as c:
        cur=c.execute("UPDATE orders SET status=? WHERE ticket=?",(status,ticket.upper()))
        c.commit()
    if not cur.rowcount: return jsonify({"error":"Order not found."}),404
    return jsonify({"ok":True})

@app.get("/api/admin/menu")
@admin_required
def admin_menu():
    with db() as c: rows=c.execute("SELECT * FROM menu ORDER BY id DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/admin/menu")
@admin_required
def add_menu():
    data=request.form if request.form else (request.get_json(silent=True) or {})
    name=str(data.get("name","")).strip(); category=str(data.get("category","")).strip()
    try: price=float(data.get("price",0))
    except: price=0
    if not name or not category or price <= 0: return jsonify({"error":"Name, category and a price above zero are required."}),400
    image=str(data.get("image","")).strip()
    file=request.files.get("photo")
    if file and file.filename:
        ext=file.filename.rsplit(".",1)[-1].lower()
        if ext not in ALLOWED: return jsonify({"error":"Use JPG, PNG or WEBP images."}),400
        filename=secure_filename(f"{int(time.time())}_{file.filename}")
        file.save(os.path.join(UPLOAD_DIR,filename)); image="/static/uploads/"+filename
    with db() as c:
        cur=c.execute("INSERT INTO menu(name,category,description,price,image) VALUES(?,?,?,?,?)",
                      (name,category,str(data.get("description","")),price,image))
        c.commit(); new_id=cur.lastrowid
    return jsonify({"id":new_id}),201

@app.patch("/api/admin/menu/<int:item_id>")
@admin_required
def edit_menu(item_id):
    data=request.get_json(silent=True) or {}
    with db() as c:
        old=c.execute("SELECT * FROM menu WHERE id=?",(item_id,)).fetchone()
        if not old: return jsonify({"error":"Menu item not found."}),404
        name=str(data.get("name",old["name"])).strip()
        category=str(data.get("category",old["category"])).strip()
        try: price=float(data.get("price",old["price"]))
        except: return jsonify({"error":"Invalid price."}),400
        c.execute("UPDATE menu SET name=?,category=?,description=?,price=?,available=? WHERE id=?",
                  (name,category,data.get("description",old["description"]),price,int(data.get("available",old["available"])),item_id))
        c.commit()
    return jsonify({"ok":True})

@app.delete("/api/admin/menu/<int:item_id>")
@admin_required
def delete_menu(item_id):
    with db() as c:
        c.execute("DELETE FROM menu WHERE id=?",(item_id,)); c.commit()
    return jsonify({"ok":True})

@app.get("/health")
def health():
    return jsonify({"status":"ok"})

init_db()
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT",5000)), debug=True)
