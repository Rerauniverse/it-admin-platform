import datetime, hashlib, hmac, io, os, re, secrets, sqlite3, tempfile
from collections import defaultdict
from contextlib import contextmanager
from typing import List, Optional
from urllib.parse import quote
import openpyxl
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel

DB_PATH = os.environ.get("DB_PATH", "./data/assets.db")
def _load_or_create_secret():
    env_k = os.environ.get("SECRET_KEY", "").strip()
    if env_k: return env_k
    kf = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), ".secret_key")
    try:
        if os.path.isfile(kf):
            v = open(kf, "r", encoding="utf-8").read().strip()
            if len(v) >= 32: return v
        os.makedirs(os.path.dirname(kf), exist_ok=True)
        v = secrets.token_hex(32)
        open(kf, "w", encoding="utf-8").write(v)
        try: os.chmod(kf, 0o600)
        except Exception: pass
        return v
    except Exception:
        return secrets.token_hex(32)
SECRET_KEY = _load_or_create_secret()
DEFAULT_ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
DEFAULT_ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin123")

app = FastAPI(title="ITAdmin 固定资产管理系统（企业版）")

SHEET_MAP = {
    "示例公司电脑": ("示例公司", "IT资产", "电脑"),
    "示例公司显示器": ("示例公司", "IT资产", "显示器"),
    "示例公司电视": ("示例公司", "行政资产", "会议/电视设备"),
    "示例公司打印机": ("示例公司", "IT资产", "打印机"),
    "示例公司主机 服务器": ("示例公司", "IT资产", "主机/服务器"),
    "示例公司平板电脑": ("示例公司", "IT资产", "平板电脑"),
    "示例公司机房设备": ("示例公司", "IT资产", "机房设备"),
    "示例公司展屏设备": ("示例公司", "IT资产", "展屏设备"),
    "示例公司软件资产": ("示例公司", "IT资产", "软件资产"),
    "国兴 电脑": ("国兴", "IT资产", "电脑"),
}
PREFIX_MAP = {
    "电脑": "ASSET-PC", "显示器": "ASSET-MON", "会议/电视设备": "ASSET-TV", "电视": "ASSET-TV",
    "打印机": "ASSET-PRT", "主机/服务器": "ASSET-SRV", "主机 服务器": "ASSET-SRV", "平板电脑": "ASSET-PAD",
    "机房设备": "ASSET-NET", "展屏设备": "ASSET-VIDEO", "软件资产": "ASSET-LIC",
    "办公家具": "ASSET-FUR", "行政电器": "ASSET-APP", "门禁/安防": "ASSET-SEC", "其他行政资产": "ASSET-ADM",
}
DEFAULT_DEP_YEARS = {
    "电脑": 3, "显示器": 3, "平板电脑": 3, "打印机": 3, "软件资产": 3,
    "主机/服务器": 5, "主机 服务器": 5, "机房设备": 5, "展屏设备": 5, "会议/电视设备": 5, "电视": 5,
    "办公家具": 5, "行政电器": 5, "门禁/安防": 5, "其他行政资产": 5,
}

def hash_pw(pw: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(8)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return f"{salt}${dk}"

def verify_pw(pw: str, stored: str) -> bool:
    if "$" not in stored: return False
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_pw(pw, salt), stored)

def sign_session(username: str, role: str) -> str:
    payload = f"{username}|{role}"
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"

def verify_session(token: Optional[str]):
    if not token or token.count("|") != 2: return None
    u, r, sig = token.split("|")
    exp = hmac.new(SECRET_KEY.encode(), f"{u}|{r}".encode(), hashlib.sha256).hexdigest()
    return {"username": u, "role": r} if hmac.compare_digest(sig, exp) else None

@contextmanager
def get_conn():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn; conn.commit()
    except Exception:
        conn.rollback(); raise
    finally:
        conn.close()

def init_db():
    with get_conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            display_name TEXT DEFAULT '',
            role TEXT DEFAULT 'admin',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_domain TEXT DEFAULT 'IT资产',
            asset_code TEXT DEFAULT '', entity TEXT DEFAULT '示例公司', category TEXT NOT NULL,
            status TEXT DEFAULT '使用中', brand TEXT DEFAULT '', name TEXT DEFAULT '', model TEXT DEFAULT '',
            serial_number TEXT DEFAULT '', quantity INTEGER DEFAULT 1, channel TEXT DEFAULT '',
            price REAL, issue_date TEXT DEFAULT '', current_user TEXT DEFAULT '', department TEXT DEFAULT '',
            location TEXT DEFAULT '', receive_date TEXT DEFAULT '', accessories TEXT DEFAULT '',
            notes TEXT DEFAULT '', return_date TEXT DEFAULT '', change_date TEXT DEFAULT '',
            previous_user TEXT DEFAULT '', depreciation_years INTEGER DEFAULT 3, residual_rate REAL DEFAULT 5.0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS asset_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER NOT NULL, asset_code TEXT DEFAULT '',
            action TEXT NOT NULL, from_user TEXT DEFAULT '', to_user TEXT DEFAULT '',
            to_department TEXT DEFAULT '', action_date TEXT DEFAULT '', operator TEXT DEFAULT 'admin', notes TEXT DEFAULT '',
            FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS special_roster (
            id INTEGER PRIMARY KEY AUTOINCREMENT, roster_type TEXT NOT NULL, person_name TEXT DEFAULT '',
            device_info TEXT DEFAULT '', model_detail TEXT DEFAULT '', serial_number TEXT DEFAULT '', notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS inventory_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL, scope_domain TEXT DEFAULT '', scope_department TEXT DEFAULT '',
            status TEXT DEFAULT '进行中', created_by TEXT DEFAULT 'admin',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP, finished_at TEXT DEFAULT ''
        );
                CREATE TABLE IF NOT EXISTS door_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            api_url TEXT DEFAULT '',
            method TEXT DEFAULT 'GET',
            client_id TEXT DEFAULT '',
            auth_token TEXT DEFAULT '',
            body_json TEXT DEFAULT '{}',
            login_user TEXT DEFAULT '',
            login_pass TEXT DEFAULT ''
        );
                CREATE TABLE IF NOT EXISTS renewals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT DEFAULT '网络专线',
            vendor TEXT DEFAULT '',
            contact TEXT DEFAULT '',
            start_date TEXT DEFAULT '',
            expire_date TEXT DEFAULT '',
            remind_days INTEGER DEFAULT 30,
            cost REAL,
            cycle TEXT DEFAULT '年付',
            status TEXT DEFAULT '生效中',
            notes TEXT DEFAULT '',
            last_notified_date TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS mail_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER DEFAULT 0,
            smtp_host TEXT DEFAULT '',
            smtp_port INTEGER DEFAULT 465,
            use_ssl INTEGER DEFAULT 1,
            smtp_user TEXT DEFAULT '',
            smtp_pass TEXT DEFAULT '',
            to_emails TEXT DEFAULT '',
            check_hour INTEGER DEFAULT 9,
            workday_only INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS inventory_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, asset_id INTEGER NOT NULL,
            asset_domain TEXT DEFAULT '', asset_code TEXT DEFAULT '', category TEXT DEFAULT '',
            name TEXT DEFAULT '', model TEXT DEFAULT '', serial_number TEXT DEFAULT '',
            expected_user TEXT DEFAULT '', expected_department TEXT DEFAULT '', expected_location TEXT DEFAULT '',
            check_status TEXT DEFAULT '未盘点', actual_note TEXT DEFAULT '', checked_by TEXT DEFAULT '', checked_at TEXT DEFAULT '',
            FOREIGN KEY(task_id) REFERENCES inventory_tasks(id) ON DELETE CASCADE
        );""")
        cols = {r[1] for r in c.execute("PRAGMA table_info(assets)").fetchall()}
        if "asset_domain" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN asset_domain TEXT DEFAULT 'IT资产'")
        if "depreciation_years" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN depreciation_years INTEGER DEFAULT 3")
        if "residual_rate" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN residual_rate REAL DEFAULT 5.0")
        hcols = {r[1] for r in c.execute("PRAGMA table_info(asset_history)").fetchall()}
        if "operator" not in hcols:
            c.execute("ALTER TABLE asset_history ADD COLUMN operator TEXT DEFAULT 'admin'")
        ucols = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
        dcols = {r[1] for r in c.execute("PRAGMA table_info(door_config)").fetchall()}
        if "login_user" not in dcols: c.execute("ALTER TABLE door_config ADD COLUMN login_user TEXT DEFAULT ''")
        if "login_pass" not in dcols: c.execute("ALTER TABLE door_config ADD COLUMN login_pass TEXT DEFAULT ''")
        if "modules" not in ucols:
            c.execute("ALTER TABLE users ADD COLUMN modules TEXT DEFAULT 'dash,asset,net,renewals,door,settings'")
        if c.execute("SELECT COUNT(*) FROM renewals").fetchone()[0] == 0:
            c.executemany(
                "INSERT INTO renewals(title,category,vendor,start_date,expire_date,remind_days,cost,cycle,status,notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
                [
                    ("华为防火墙 USG6000F-S125 高级威胁防护授权 (IPS/AV/URL)", "安全与软件授权", "华为", "2026-04-01", "2028-04-01", 30, None, "两年付", "生效中", "含2年高级威胁防护授权，请按实际合同核对起止日期"),
                    ("中国电信外网静态 IP 专线 (203.0.113.2-198)", "网络专线", "中国电信", "2026-04-01", "2027-04-01", 30, None, "年付", "生效中", "防火墙9口电信Wan，请按合同核对到期日与年费"),
                    ("中国联通外网静态 IP 专线 (198.51.100.1-131)", "网络专线", "中国联通", "2026-04-01", "2027-04-01", 30, None, "年付", "生效中", "防火墙8口联通Wan，请按合同核对到期日与年费"),
                ]
            )
        if c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            c.execute("INSERT INTO users(username,password_hash,display_name,role,modules) VALUES(?,?,?,?,?)",
                      (DEFAULT_ADMIN_USER, hash_pw(DEFAULT_ADMIN_PASS), "系统管理员", "admin", "dash,asset,net,door,settings"))
        try:
            c.execute("ALTER TABLE mail_config ADD COLUMN workday_only INTEGER DEFAULT 0")
        except Exception:
            pass

init_db()

def require_user(request: Request):
    sess = verify_session(request.cookies.get("itadmin_session"))
    if not sess:
        raise HTTPException(401, "请先登录管理员账号")
    return sess

def get_allowed_domains(username: str) -> List[str]:
    with get_conn() as c:
        r = c.execute("SELECT role, COALESCE(modules,'dash,asset,asset_it,asset_admin,net,renewals,door,settings') modules FROM users WHERE username=?", (username,)).fetchone()
    if not r:
        return []
    mods = [x.strip() for x in (r["modules"] or "").split(",") if x.strip()]
    has_it = "asset_it" in mods
    has_adm = "asset_admin" in mods
    if has_it or has_adm:
        out = []
        if has_it: out.append("IT资产")
        if has_adm: out.append("行政资产")
        return out
    if "asset" in mods:
        return ["IT资产", "行政资产"]
    return []

def require_admin(user=Depends(require_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "仅管理员可执行此操作")
    return user

class LoginIn(BaseModel):
    username: str; password: str

class ChangePwIn(BaseModel):
    old_password: str; new_password: str

class CreateUserIn(BaseModel):
    username: str; password: str; display_name: str = ""; role: str = "admin"; modules: str = "dash,asset,net,door,settings"

class UpdateUserModIn(BaseModel):
    role: str = "admin"; modules: str = "dash,asset,net,door,settings"

class ResetUserPwIn(BaseModel):
    new_password: str

class AssetIn(BaseModel):
    asset_domain: str = "IT资产"
    asset_code: str = ""; entity: str = "示例公司"; category: str = "电脑"; status: str = "使用中"
    brand: str = ""; name: str = ""; model: str = ""; serial_number: str = ""; quantity: int = 1
    channel: str = ""; price: Optional[float] = None; issue_date: str = ""; current_user: str = ""
    department: str = ""; location: str = ""; receive_date: str = ""; accessories: str = ""; notes: str = ""
    return_date: str = ""; change_date: str = ""; previous_user: str = ""
    depreciation_years: int = 3; residual_rate: float = 5.0

class TransferIn(BaseModel):
    action: str; to_user: str = ""; to_department: str = ""; to_location: str = ""; action_date: str = ""; notes: str = ""

class BatchIn(BaseModel):
    ids: List[int]; asset_domain: Optional[str] = None; status: Optional[str] = None
    department: Optional[str] = None; location: Optional[str] = None
    depreciation_years: Optional[int] = None; residual_rate: Optional[float] = None; delete: bool = False

class RosterIn(BaseModel):
    roster_type: str; person_name: str; device_info: str = ""; model_detail: str = ""; serial_number: str = ""; notes: str = ""

class InvTaskIn(BaseModel):
    title: str; scope_domain: str = ""; scope_department: str = ""

class InvCheckIn(BaseModel):
    check_status: str; actual_note: str = ""

class InvScanIn(BaseModel):
    keyword: str

def s_val(v):
    if v is None: return ""
    if isinstance(v, (datetime.datetime, datetime.date)): return v.strftime("%Y-%m-%d")
    s = str(v).strip()
    return "" if s in ("/", "-", "None") else s

def d_val(v):
    s = s_val(v)
    m = re.match(r"^(\d{4})[./-](\d{1,2})[./-](\d{1,2})$", s)
    if m: return f"{int(m[1]):04d}-{int(m[2]):02d}-{int(m[3]):02d}"
    m2 = re.match(r"^(\d{1,2})[./-](\d{1,2})$", s)
    return f"2026-{int(m2[1]):02d}-{int(m2[2]):02d}" if m2 else s

def calc_depreciation(asset: dict, as_of: Optional[datetime.date] = None) -> dict:
    today = as_of or datetime.date.today()
    price = asset.get("price")
    years = max(1, int(asset.get("depreciation_years") or DEFAULT_DEP_YEARS.get(asset.get("category", ""), 3)))
    res_rate = float(asset.get("residual_rate") if asset.get("residual_rate") is not None else 5.0)
    res_rate = max(0.0, min(50.0, res_rate))
    start_str = asset.get("issue_date") or asset.get("receive_date") or ""
    start_dt = None
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", start_str)
    if m:
        try: start_dt = datetime.date(int(m[1]), int(m[2]), int(m[3]))
        except ValueError: start_dt = None

    if price is None or price <= 0:
        return {"start_date": start_str, "years": years, "residual_rate": res_rate, "residual_value": 0.0,
                "months_total": years*12, "months_used": 0, "monthly_dep": 0.0, "accumulated_dep": 0.0,
                "net_value": 0.0, "dep_status": "缺购入价格"}

    residual_val = round(price * (res_rate / 100.0), 2)
    depreciable = max(0.0, price - residual_val)
    total_months = years * 12
    monthly_dep = round(depreciable / total_months, 2)

    if not start_dt:
        return {"start_date": start_str, "years": years, "residual_rate": res_rate, "residual_value": residual_val,
                "months_total": total_months, "months_used": 0, "monthly_dep": monthly_dep, "accumulated_dep": 0.0,
                "net_value": round(price, 2), "dep_status": "缺启用日期"}

    months_used = (today.year - start_dt.year) * 12 + (today.month - start_dt.month)
    if today.day < start_dt.day:
        months_used -= 1
    months_used = max(0, min(total_months, months_used))
    if months_used >= total_months:
        accumulated = round(depreciable, 2)
        net_val = residual_val
        dep_status = "已提足折旧"
    else:
        accumulated = round(min(depreciable, monthly_dep * months_used), 2)
        net_val = round(max(residual_val, price - accumulated), 2)
        dep_status = "即将提足" if (total_months - months_used) <= 3 else "正常折旧中"

    return {"start_date": start_str, "years": years, "residual_rate": res_rate, "residual_value": residual_val,
            "months_total": total_months, "months_used": months_used, "monthly_dep": monthly_dep,
            "accumulated_dep": accumulated, "net_value": net_val, "dep_status": dep_status}

def import_xlsx(path: str, clear: bool, operator: str):
    allowed = get_allowed_domains(operator)
    if not allowed:
        raise HTTPException(403, "当前账号无资产导入权限")
    wb = openpyxl.load_workbook(path, data_only=True)
    cnt, hcnt, rcnt = 0, 0, 0
    # 覆盖导入前自动留存一份安全快照，防止误操作
    if clear:
        try:
            bdir = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "backups")
            os.makedirs(bdir, exist_ok=True)
            snap_fp = os.path.join(bdir, f"assets_before_import_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.db")
            _s = sqlite3.connect(DB_PATH); _d = sqlite3.connect(snap_fp)
            try: _s.backup(_d)
            finally: _d.close(); _s.close()
        except Exception:
            pass
    with get_conn() as conn:
        if clear:
            ph_d = ",".join(["?"] * len(allowed))
            conn.execute(f"DELETE FROM asset_history WHERE asset_id IN (SELECT id FROM assets WHERE COALESCE(asset_domain,'IT资产') IN ({ph_d}))", allowed)
            conn.execute(f"DELETE FROM assets WHERE COALESCE(asset_domain,'IT资产') IN ({ph_d})", allowed)
            if "IT资产" in allowed and "行政资产" in allowed:
                conn.execute("DELETE FROM special_roster")
        for sname in wb.sheetnames:
            if sname in ("Sheet1", "填写说明"): continue
            rows = list(wb[sname].iter_rows(values_only=True))
            if sname == "设备统计名单":
                if "IT资产" not in allowed:
                    continue
                for r in rows[2:]:
                    c0, c1, c2 = s_val(r[0]) if len(r)>0 else "", s_val(r[1]) if len(r)>1 else "", s_val(r[2]) if len(r)>2 else ""
                    c4, c5, c6 = s_val(r[4]) if len(r)>4 else "", s_val(r[5]) if len(r)>5 else "", s_val(r[6]) if len(r)>6 else ""
                    if c0: conn.execute("INSERT INTO special_roster(roster_type,person_name,device_info) VALUES(?,?,?)", ("公司设备名单", c0, c1)); rcnt += 1
                    if c2: conn.execute("INSERT INTO special_roster(roster_type,person_name,device_info,notes) VALUES(?,?,?,?)", ("自备电脑名单", c2, "自备电脑", "待确认" if "待确认" in c2 else "")); rcnt += 1
                    if c4: conn.execute("INSERT INTO special_roster(roster_type,person_name,device_info,model_detail,serial_number,notes) VALUES(?,?,?,?,?,?)", ("特殊情况/报销设备", c4.split()[0], c4, c5, c6, c4)); rcnt += 1
                continue
            hidx, cmap = -1, {}
            for i, r in enumerate(rows[:5]):
                ts = [s_val(x) for x in r]
                if any("资产编号" in t for t in ts) or "名称" in ts:
                    hidx = i
                    for j, t in enumerate(ts):
                        for k, kw in [("dom","资产模块"),("ent","归属主体"),("cat","分类"),("status","状态"),("code","资产编号"),("brand","品牌"),("model","型号"),
                                      ("sn","序列号"),("qty","数量"),("loc","楼层"),("loc","位置"),("ch","购货渠道"),("price","价格"),
                                      ("depy","折旧年限"),("resr","残值率"),("idate","发放时间"),("rdate","领用日期"),("acc","配件"),("notes","备注"),
                                      ("ret","归还日期"),("cdate","变更日期"),("cdept","变更使用人部门"),("cuser","变更使用人")]:
                            if kw in t and k not in cmap: cmap[k] = j
                        if t == "名称": cmap["name"] = j
                        elif t in ("使用人", "当前使用人"): cmap["user"] = j
                        elif t in ("使用部门", "部门"): cmap["dept"] = j
                    break
            if hidx < 0: continue
            default_dom = "行政资产" if "行政" in sname else "IT资产"
            default_cat = "办公家具" if default_dom == "行政资产" else "电脑"
            ent_def, dom_def, cat_def = SHEET_MAP.get(sname, ("示例公司", default_dom, sname if "模板" not in sname else default_cat))
            for r in rows[hidx+1:]:
                g = lambda k: r[cmap[k]] if k in cmap and cmap[k] < len(r) else None
                if "示例行（导入前请删除）" in s_val(g("notes")): continue
                ent = s_val(g("ent")) or ent_def
                raw_dom = s_val(g("dom"))
                dom = "行政资产" if "行政" in raw_dom else ("IT资产" if "IT" in raw_dom.upper() else dom_def)
                if dom not in allowed:
                    dom = allowed[0]
                cat = s_val(g("cat")) or cat_def
                try: dep_y = max(1, int(float(g("depy")))) if s_val(g("depy")) else DEFAULT_DEP_YEARS.get(cat, 5 if dom == "行政资产" else 3)
                except: dep_y = DEFAULT_DEP_YEARS.get(cat, 5 if dom == "行政资产" else 3)
                try: res_r = float(str(g("resr")).replace("%","")) if s_val(g("resr")) else 5.0
                except: res_r = 5.0
                code, brand, name, model = s_val(g("code")), s_val(g("brand")), s_val(g("name")), s_val(g("model"))
                sn = re.sub(r"^S/N[：:]\s*", "", s_val(g("sn")), flags=re.I)
                if not any([code, brand, name, model, sn]): continue
                try: qty = max(1, int(float(g("qty") or 1)))
                except: qty = 1
                try: price = float(str(g("price")).replace(",","")) if s_val(g("price")) else None
                except: price = None
                u, d, cu, cd = s_val(g("user")), s_val(g("dept")), s_val(g("cuser")), s_val(g("cdept"))
                cur_u, cur_d, prev_u = (cu, cd or d, u) if (cu and cu != u) else (u, d, "")
                loc, notes = s_val(g("loc")), s_val(g("notes"))
                if not loc and any(k in cur_u for k in ("会议室","前台","机房","层")): loc = cur_u
                raw_st = s_val(g("status"))
                st = "闲置" if "闲置" in raw_st else ("使用中" if ("使用" in raw_st or cur_u or loc or cur_d) else "闲置")
                ret_d, chg_d = d_val(g("ret")), d_val(g("cdate"))
                cur = conn.execute(
                    """INSERT INTO assets(asset_domain,asset_code,entity,category,status,brand,name,model,serial_number,quantity,
                       channel,price,issue_date,current_user,department,location,receive_date,accessories,notes,
                       return_date,change_date,previous_user,depreciation_years,residual_rate)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (dom, code, ent, cat, st, brand, name, model, sn, qty, s_val(g("ch")), price, d_val(g("idate")),
                     cur_u, cur_d, loc, d_val(g("rdate")), s_val(g("acc")), notes, ret_d, chg_d, prev_u, dep_y, res_r))
                aid = cur.lastrowid; cnt += 1
                if ret_d:
                    conn.execute("INSERT INTO asset_history(asset_id,asset_code,action,from_user,to_user,to_department,action_date,operator,notes) VALUES(?,?,?,?,?,?,?,?,?)",
                                 (aid, code, "归还", u, "资产库", "", ret_d, operator, notes or "历史归还记录")); hcnt += 1
                if cu:
                    conn.execute("INSERT INTO asset_history(asset_id,asset_code,action,from_user,to_user,to_department,action_date,operator,notes) VALUES(?,?,?,?,?,?,?,?,?)",
                                 (aid, code, "变更领用", u, cu, cd or d, chg_d, operator, notes or "原表变更记录")); hcnt += 1
    return {"imported_assets": cnt, "imported_history": hcnt, "imported_roster": rcnt}

@app.get("/api/auth/me")
def auth_me(request: Request):
    s = verify_session(request.cookies.get("itadmin_session"))
    if not s: return {"authenticated": False}
    with get_conn() as c:
        u = c.execute("SELECT id, username, display_name, role, COALESCE(modules,'dash,asset,net,renewals,door,settings') modules FROM users WHERE username=?", (s["username"],)).fetchone()
    return {"authenticated": True, "user": dict(u)} if u else {"authenticated": False}

@app.post("/api/auth/login")
def auth_login(p: LoginIn, response: Response):
    with get_conn() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (p.username.strip(),)).fetchone()
    if not u or not verify_pw(p.password, u["password_hash"]):
        raise HTTPException(401, "账号或密码错误")
    token = sign_session(u["username"], u["role"])
    response.set_cookie("itadmin_session", token, httponly=True, samesite="lax", max_age=7*86400)
    return {"ok": True, "user": {"username": u["username"], "display_name": u["display_name"], "role": u["role"]}}

@app.post("/api/auth/logout")
def auth_logout(response: Response):
    response.delete_cookie("itadmin_session")
    return {"ok": True}

@app.post("/api/auth/change-password")
def change_pw(p: ChangePwIn, user=Depends(require_user)):
    if len(p.new_password) < 4: raise HTTPException(400, "新密码至少 4 位")
    with get_conn() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (user["username"],)).fetchone()
        if not u or not verify_pw(p.old_password, u["password_hash"]):
            raise HTTPException(400, "原密码错误")
        c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(p.new_password), u["id"]))
    return {"ok": True}

class VerifyAdminIn(BaseModel):
    password: str

@app.post("/api/auth/verify-admin")
def verify_admin_pw(p: VerifyAdminIn, user=Depends(require_user)):
    with get_conn() as c:
        admins = c.execute("SELECT password_hash FROM users WHERE role='admin'").fetchall()
    for a in admins:
        if verify_pw(p.password, a["password_hash"]):
            return {"ok": True}
    raise HTTPException(403, "管理员密码错误")

@app.get("/api/users")
def list_users(user=Depends(require_admin)):
    with get_conn() as c:
        return {"items": [dict(r) for r in c.execute("SELECT id, username, display_name, role, COALESCE(modules,'dash,asset,net,renewals,door,settings') modules, created_at FROM users ORDER BY id").fetchall()]}

@app.post("/api/users")
def create_user(p: CreateUserIn, user=Depends(require_admin)):
    if len(p.username.strip()) < 2 or len(p.password) < 4:
        raise HTTPException(400, "用户名至少2位、密码至少4位")
    try:
        with get_conn() as c:
            c.execute("INSERT INTO users(username,password_hash,display_name,role,modules) VALUES(?,?,?,?,?)",
                      (p.username.strip(), hash_pw(p.password), p.display_name.strip() or p.username.strip(), p.role, p.modules or "asset"))
    except sqlite3.IntegrityError:
        raise HTTPException(400, "该用户名已存在")
    return {"ok": True}

@app.put("/api/users/{uid}/modules")
def upd_user_modules(uid: int, p: UpdateUserModIn, user=Depends(require_admin)):
    with get_conn() as c:
        c.execute("UPDATE users SET role=?, modules=? WHERE id=?", (p.role, p.modules or "asset", uid))
    return {"ok": True}

@app.put("/api/users/{uid}/password")
def admin_reset_user_pw(uid: int, p: ResetUserPwIn, user=Depends(require_admin)):
    if len((p.new_password or "").strip()) < 4:
        raise HTTPException(400, "新密码至少 4 位")
    with get_conn() as c:
        target = c.execute("SELECT username, display_name FROM users WHERE id=?", (uid,)).fetchone()
        if not target:
            raise HTTPException(404, "账号不存在")
        c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(p.new_password), uid))
    if "_v8_write_audit" in globals():
        _v8_write_audit(user["username"], user["username"], "账号权限", "管理员重置账号密码", f"目标账号：{target['username']}（{target['display_name'] or target['username']}）", "", 200)
    return {"ok": True}

@app.delete("/api/users/{uid}")
def del_user(uid: int, user=Depends(require_admin)):
    with get_conn() as c:
        u = c.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
        if u and u["username"] == user["username"]: raise HTTPException(400, "不能删除当前登录账号")
        c.execute("DELETE FROM users WHERE id=?", (uid,))
    return {"ok": True}

@app.get("/api/stats")
def stats(user=Depends(require_user)):
    allowed = get_allowed_domains(user["username"])
    if not allowed:
        d_wh, d_ps = "1=0", []
    else:
        d_wh, d_ps = f"COALESCE(asset_domain,'IT资产') IN ({','.join(['?']*len(allowed))})", list(allowed)
    with get_conn() as c:
        rows = [dict(r) for r in c.execute(f"SELECT * FROM assets WHERE {d_wh}", d_ps).fetchall()]
        dups = [dict(r) for r in c.execute(f"SELECT asset_code, COUNT(*) cnt FROM assets WHERE {d_wh} AND asset_code!='' GROUP BY asset_code HAVING cnt>1", d_ps).fetchall()]
        cats = [dict(r) for r in c.execute(f"SELECT category, asset_domain, COUNT(*) records, SUM(quantity) units, COALESCE(SUM(price),0) val FROM assets WHERE {d_wh} GROUP BY category, asset_domain ORDER BY units DESC", d_ps).fetchall()]
        depts = [dict(r) for r in c.execute(f"SELECT CASE WHEN department='' THEN '未分配/公共区域' ELSE department END dept, COUNT(*) records, SUM(quantity) units FROM assets WHERE {d_wh} GROUP BY department ORDER BY records DESC LIMIT 12", d_ps).fetchall()]
        bad_dates = [dict(r) for r in c.execute(f"SELECT id, asset_code, name, issue_date FROM assets WHERE {d_wh} AND (issue_date LIKE '2027%' OR issue_date LIKE '%.')", d_ps).fetchall()]
        miss_code = c.execute(f"SELECT COUNT(*) FROM assets WHERE {d_wh} AND asset_code=''", d_ps).fetchone()[0]

    s = {"total_records": len(rows), "total_units": 0, "it_units": 0, "admin_units": 0, "in_use": 0, "idle": 0,
         "repair": 0, "retired": 0, "total_value": 0.0, "total_net_value": 0.0, "total_acc_dep": 0.0, "monthly_dep": 0.0}
    for r in rows:
        q = int(r.get("quantity") or 1)
        s["total_units"] += q
        if (r.get("asset_domain") or "IT资产") == "行政资产": s["admin_units"] += q
        else: s["it_units"] += q
        st = r.get("status")
        if st == "使用中": s["in_use"] += q
        elif st == "闲置": s["idle"] += q
        elif st == "维修中": s["repair"] += q
        elif st == "已报废": s["retired"] += q
        if r.get("price"): s["total_value"] += float(r["price"])
        dep = calc_depreciation(r)
        s["total_net_value"] += dep["net_value"]
        s["total_acc_dep"] += dep["accumulated_dep"]
        if dep["dep_status"] in ("正常折旧中", "即将提足"): s["monthly_dep"] += dep["monthly_dep"]
    for k in ("total_value", "total_net_value", "total_acc_dep", "monthly_dep"): s[k] = round(s[k], 2)
    return {"summary": s, "duplicates": dups, "categories": cats, "departments": depts, "bad_dates": bad_dates, "missing_code": miss_code}

@app.get("/api/filters")
def filters(domain: str = "", user=Depends(require_user)):
    wh = "WHERE asset_domain=?" if domain else ""
    ps = [domain] if domain else []
    with get_conn() as c:
        return {
            "categories": [r[0] for r in c.execute(f"SELECT DISTINCT category FROM assets {wh} ORDER BY category", ps).fetchall() if r[0]],
            "brands": [r[0] for r in c.execute("SELECT DISTINCT brand FROM assets WHERE brand!='' ORDER BY brand").fetchall() if r[0]],
            "departments": [r[0] for r in c.execute("SELECT DISTINCT department FROM assets WHERE department!='' ORDER BY department").fetchall()],
            "entities": [r[0] for r in c.execute("SELECT DISTINCT entity FROM assets WHERE entity!='' ORDER BY entity").fetchall()],
        }

@app.get("/api/assets")
def list_assets(domain: str = "", q: str = "", category: str = "", status: str = "", department: str = "", entity: str = "", only_dups: bool = False, anomaly: str = "", user=Depends(require_user)):
    allowed = get_allowed_domains(user["username"])
    if not allowed:
        return {"items": []}
    if domain and domain not in allowed:
        return {"items": []}
    wh, ps = [f"COALESCE(asset_domain,'IT资产') IN ({','.join(['?']*len(allowed))})"], list(allowed)
    if domain: wh.append("asset_domain=?"); ps.append(domain)
    if q.strip():
        kw = f"%{q.strip()}%"
        wh.append("(asset_code LIKE ? OR brand LIKE ? OR name LIKE ? OR model LIKE ? OR serial_number LIKE ? OR current_user LIKE ? OR department LIKE ? OR location LIKE ? OR notes LIKE ? OR accessories LIKE ?)")
        ps.extend([kw]*10)
    if category: wh.append("category=?"); ps.append(category)
    if status: wh.append("status=?"); ps.append(status)
    if department: wh.append("department=?"); ps.append(department)
    if entity: wh.append("entity=?"); ps.append(entity)
    if only_dups or anomaly == "dups": wh.append("asset_code IN (SELECT asset_code FROM assets WHERE asset_code!='' GROUP BY asset_code HAVING COUNT(*)>1)")
    if anomaly == "bad_date": wh.append("(issue_date LIKE '2027%' OR issue_date LIKE '%.')")
    if anomaly == "missing_code": wh.append("asset_code=''")
    sql = "SELECT * FROM assets " + ("WHERE " + " AND ".join(wh) if wh else "") + " ORDER BY id DESC"
    with get_conn() as c:
        items = []
        for r in c.execute(sql, ps).fetchall():
            d = dict(r); d["dep"] = calc_depreciation(d); items.append(d)
    return {"items": items}

@app.get("/api/assets/template")
def api_asset_template(domain: str = "IT资产", user=Depends(require_user)):
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    is_admin = "行政" in (domain or "") or (domain or "").strip().lower() in ("admin", "xz", "office")
    dom_name = "行政资产" if is_admin else "IT资产"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = f"{dom_name}导入模板"

    headers = [
        ("资产模块", 12), ("状态", 10), ("资产编号", 22), ("归属主体", 14), ("资产分类", 14),
        ("品牌", 12), ("名称", 20), ("型号", 22), ("序列号", 22), ("数量", 8),
        ("购货渠道", 13), ("购入价格", 12), ("折旧年限", 10), ("残值率%", 10), ("发放时间", 13),
        ("使用人", 13), ("使用部门", 16), ("所在楼层/位置", 16), ("领用日期", 13), ("配件", 20), ("备注", 28),
    ]
    h_fill = PatternFill(start_color="111827", end_color="111827", fill_type="solid")
    h_font = Font(name="Microsoft YaHei", size=10, bold=True, color="FFFFFF")
    s_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    s_font = Font(name="Microsoft YaHei", size=10, color="475569")
    thin = Side(style="thin", color="CBD5E1")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    for i, (label, width) in enumerate(headers, 1):
        c = ws.cell(row=1, column=i, value=label)
        c.fill, c.font, c.border = h_fill, h_font, border
        c.alignment = Alignment(horizontal="center", vertical="center")
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.row_dimensions[1].height = 24
    ws.freeze_panes = "A2"

    sample = (
        ["行政资产", "使用中", "ASSET-FUR-2026-001", "示例公司", "办公家具", "永艺", "人体工学办公椅", "沃克PRO", "", 1, "京东企业购", 899, 5, 5, "2026-11-04", "李四", "人力行政中心", "10号楼1层", "2026-11-04", "头枕、脚踏", "示例行（导入前请删除）"]
        if is_admin else
        ["IT资产", "使用中", "ASSET-PC-2026-001", "示例公司", "电脑", "联想", "ThinkPad X1 Carbon", "Gen 12", "PF4XXXX01", 1, "京东自营", 9899, 3, 5, "2026-11-04", "张三", "技术研发中心", "10号楼2层", "2026-11-04", "原装电源适配器、鼠标", "示例行（导入前请删除）"]
    )
    for i, val in enumerate(sample, 1):
        c = ws.cell(row=2, column=i, value=val)
        c.fill, c.font, c.border = s_fill, s_font, border
        c.alignment = Alignment(horizontal="center" if i in (1, 2, 10, 12, 13, 14, 15, 19) else "left", vertical="center")
    ws.row_dimensions[2].height = 21

    ws2 = wb.create_sheet("填写说明")
    cat_hint = "办公家具、行政电器、会议/电视设备、门禁/安防、其他行政资产" if is_admin else "电脑、显示器、主机/服务器、平板电脑、打印机、机房设备、展屏设备、软件资产"
    notes = [
        ("字段 / 规则", "填写说明"),
        ("表头规范", "请勿修改或删除第 1 行表头列名；第 2 行为填写示例（导入时系统会自动跳过示例行，建议填表前直接删除）。"),
        ("资产模块", f"本模板默认填入「{dom_name}」，支持系统自动归入对应台账模块。"),
        ("资产分类", f"常用分类参考：{cat_hint}（也支持自定义分类）。"),
        ("资产编号", "建议按规范填写（如 ASSET-PC-2026-001 / ASSET-FUR-2026-001）；也可留空后在系统内点击「自动生成」。"),
        ("状态", "可选值：使用中、闲置、维修中、已报废（留空时若有使用人或位置默认「使用中」，否则默认「闲置」）。"),
        ("数量 / 购入价格", "仅填写纯数字，不要带“元”“¥”或千分位逗号。"),
        ("折旧年限 / 残值率%", f"默认：IT资产 3 年、行政资产 5 年，残值率 5%（直接填数字 5 即可）。"),
        ("日期格式", "发放时间、领用日期统一使用 YYYY-MM-DD 格式（例如 2026-11-04）。"),
    ]
    for r_i, (k, v) in enumerate(notes, 1):
        c1, c2 = ws2.cell(row=r_i, column=1, value=k), ws2.cell(row=r_i, column=2, value=v)
        c1.border = c2.border = border
        if r_i == 1:
            c1.fill = c2.fill = h_fill
            c1.font = c2.font = h_font
        else:
            c1.font = Font(name="Microsoft YaHei", size=10, bold=True, color="111827")
            c2.font = Font(name="Microsoft YaHei", size=10, color="334155")
    ws2.column_dimensions["A"].width = 20
    ws2.column_dimensions["B"].width = 76
    ws2.row_dimensions[1].height = 24

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    fn = f"ITAdmin_{dom_name}导入模板.xlsx"
    return StreamingResponse(
        iter([buf.read()]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=\"asset_template.xlsx\"; filename*=UTF-8''{quote(fn)}", "X-Accel-Buffering": "no"},
    )

class DeleteByIdsIn(BaseModel):
    ids: List[int]

def _cn_to_utc_str(dt_str: str, is_end: bool = False) -> str:
    s = (dt_str or "").strip().replace("T", " ")
    if len(s) == 10:
        s += " 23:59:59" if is_end else " 00:00:00"
    elif len(s) == 16:
        s += ":59" if is_end else ":00"
    dt = datetime.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
    return (dt - datetime.timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")

def _utc_to_cn_str(utc_str: str) -> str:
    if not utc_str:
        return ""
    try:
        dt = datetime.datetime.strptime(utc_str[:19], "%Y-%m-%d %H:%M:%S")
        return (dt + datetime.timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return utc_str

@app.get("/api/assets/by-time-preview")
def preview_assets_by_time(domain: str = "", start: str = "", end: str = "", user=Depends(require_admin)):
    allowed = get_allowed_domains(user["username"])
    if not allowed or (domain and domain not in allowed):
        return {"ok": True, "count": 0, "items": []}
    wh = [f"COALESCE(asset_domain,'IT资产') IN ({','.join(['?']*len(allowed))})"]
    ps = list(allowed)
    if domain:
        wh.append("asset_domain=?"); ps.append(domain)
    if start.strip():
        try:
            wh.append("created_at >= ?"); ps.append(_cn_to_utc_str(start, is_end=False))
        except Exception:
            raise HTTPException(400, "开始时间格式不正确")
    if end.strip():
        try:
            wh.append("created_at <= ?"); ps.append(_cn_to_utc_str(end, is_end=True))
        except Exception:
            raise HTTPException(400, "结束时间格式不正确")
    sql = f"SELECT id, asset_domain, asset_code, category, brand, name, model, current_user, created_at FROM assets WHERE {' AND '.join(wh)} ORDER BY id DESC LIMIT 500"
    with get_conn() as c:
        items = []
        for r in c.execute(sql, ps).fetchall():
            d = dict(r)
            d["created_at_cn"] = _utc_to_cn_str(d.get("created_at", ""))
            items.append(d)
    return {"ok": True, "count": len(items), "items": items}

@app.post("/api/assets/delete-by-time")
def delete_assets_by_time(p: DeleteByIdsIn, user=Depends(require_admin)):
    if not p.ids:
        return {"ok": True, "deleted": 0}
    allowed = get_allowed_domains(user["username"])
    if not allowed:
        raise HTTPException(403, "无资产操作权限")
    ph_i = ",".join(["?"] * len(p.ids))
    ph_d = ",".join(["?"] * len(allowed))
    with get_conn() as c:
        cur = c.execute(f"DELETE FROM assets WHERE id IN ({ph_i}) AND COALESCE(asset_domain,'IT资产') IN ({ph_d})", list(p.ids) + list(allowed))
        deleted = cur.rowcount
    if "_v8_write_audit" in globals():
        _v8_write_audit(user["username"], user["username"], "资产管理", "按时间批量删除资产", f"批量删除 {deleted} 条资产记录", "", 200)
    return {"ok": True, "deleted": deleted}

class LabelExportIn(BaseModel):
    ids: List[int]

@app.post("/api/assets/label-export")
def export_xiaobiao_datasource(p: LabelExportIn, user=Depends(require_user)):
    if not p.ids:
        raise HTTPException(400, "请先勾选至少一条资产")
    allowed = get_allowed_domains(user["username"])
    if not allowed:
        raise HTTPException(403, "无资产查看权限")
    ph_i = ",".join(["?"] * len(p.ids))
    ph_d = ",".join(["?"] * len(allowed))
    with get_conn() as c:
        rows = [dict(r) for r in c.execute(
            f"SELECT * FROM assets WHERE id IN ({ph_i}) AND COALESCE(asset_domain,'IT资产') IN ({ph_d}) ORDER BY id ASC",
            list(p.ids) + list(allowed)
        ).fetchall()]
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    ws.append(["资产编号", "品牌", "名称", "型号", "序列号", "企业名称", "资产分类", "使用人", "部门", "打印份数"])
    for r in rows:
        ent = r.get("entity") or "示例科技有限公司"
        if ent in ("示例公司", "示例公司"):
            ent = "示例科技有限公司"
        ws.append([
            r.get("asset_code") or "",
            r.get("brand") or "",
            r.get("name") or "",
            r.get("model") or "",
            r.get("serial_number") or "",
            ent,
            r.get("category") or "",
            r.get("current_user") or "",
            r.get("department") or "",
            max(1, int(r.get("quantity") or 1)),
        ])
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    fn = "小标打印_资产数据源.xlsx"
    return StreamingResponse(
        iter([buf.read()]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=\"temp.xlsx\"; filename*=UTF-8''{quote(fn)}", "X-Accel-Buffering": "no"},
    )

@app.get("/api/assets/{aid}")
def get_one(aid: int, user=Depends(require_user)):
    with get_conn() as c:
        r = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
        if not r: raise HTTPException(404, "资产不存在")
        hist = [dict(h) for h in c.execute("SELECT * FROM asset_history WHERE asset_id=? ORDER BY id DESC", (aid,)).fetchall()]
    d = dict(r); d["dep"] = calc_depreciation(d)
    return {"asset": d, "history": hist}

@app.get("/api/next-code")
def next_code(category: str = "电脑", domain: str = "IT资产", user=Depends(require_user)):
    cat = (category or "").strip()
    with get_conn() as c:
        cat_rows = [r[0] for r in c.execute("SELECT asset_code FROM assets WHERE category=? AND asset_code!=''", (cat,)).fetchall() if r[0]]
        if not cat_rows and cat:
            cat_rows = [r[0] for r in c.execute("SELECT asset_code FROM assets WHERE category=? AND asset_domain=? AND asset_code!=''", (cat, domain)).fetchall() if r[0]]
        parsed = []
        for code in cat_rows:
            m = re.match(r"^(.*?)(\d+)$", code.strip())
            if m:
                parsed.append((m.group(1), int(m.group(2)), len(m.group(2))))
        if parsed:
            from collections import Counter
            cnt = Counter(p[0] for p in parsed)
            best_p = max(cnt.keys(), key=lambda p: (cnt[p], max(n for pp, n, _ in parsed if pp == p)))
            matched = [(n, w) for pp, n, w in parsed if pp == best_p]
            mx = max(n for n, _ in matched)
            width = max(3, max(w for _, w in matched))
        else:
            default_p = "ASSET-ADM" if domain == "行政资产" else "ASSET-IT"
            best_p = f"{PREFIX_MAP.get(cat, default_p)}-{datetime.datetime.now().year}-"
            codes = [r[0] for r in c.execute("SELECT asset_code FROM assets WHERE asset_code LIKE ?", (best_p + "%",)).fetchall()]
            mx = max([int(m[1]) for x in codes if (m := re.search(r"-(\d+)$", x))] or [0])
            width = 3
        num = mx + 1
        candidate = f"{best_p}{num:0{width}d}"
        while c.execute("SELECT 1 FROM assets WHERE asset_code=?", (candidate,)).fetchone():
            num += 1
            candidate = f"{best_p}{num:0{width}d}"
    return {"code": candidate}

@app.post("/api/assets")
def add_asset(a: AssetIn, user=Depends(require_admin)):
    if a.asset_domain not in get_allowed_domains(user["username"]):
        raise HTTPException(403, f"当前账号无「{a.asset_domain}」操作权限")
    with get_conn() as c:
        cur = c.execute("""INSERT INTO assets(asset_domain,asset_code,entity,category,status,brand,name,model,serial_number,quantity,
            channel,price,issue_date,current_user,department,location,receive_date,accessories,notes,return_date,change_date,previous_user,
            depreciation_years,residual_rate) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (a.asset_domain,a.asset_code,a.entity,a.category,a.status,a.brand,a.name,a.model,a.serial_number,max(1,a.quantity),
             a.channel,a.price,a.issue_date,a.current_user,a.department,a.location,a.receive_date,a.accessories,a.notes,
             a.return_date,a.change_date,a.previous_user,max(1,a.depreciation_years),a.residual_rate))
        aid = cur.lastrowid
        c.execute("INSERT INTO asset_history(asset_id,asset_code,action,from_user,to_user,to_department,action_date,operator,notes) VALUES(?,?,?,?,?,?,?,?,?)",
                  (aid, a.asset_code, "新增入库", "", a.current_user or "资产库", a.department, a.receive_date or datetime.date.today().isoformat(), user["username"], a.notes or "手动新增"))
        return {"ok": True, "id": aid}

@app.put("/api/assets/{aid}")
def upd_asset(aid: int, a: AssetIn, user=Depends(require_admin)):
    if a.asset_domain not in get_allowed_domains(user["username"]):
        raise HTTPException(403, f"当前账号无「{a.asset_domain}」操作权限")
    with get_conn() as c:
        old = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
        if not old: raise HTTPException(404, "资产不存在")
        c.execute("""UPDATE assets SET asset_domain=?,asset_code=?,entity=?,category=?,status=?,brand=?,name=?,model=?,serial_number=?,
            quantity=?,channel=?,price=?,issue_date=?,current_user=?,department=?,location=?,receive_date=?,accessories=?,
            notes=?,return_date=?,change_date=?,previous_user=?,depreciation_years=?,residual_rate=? WHERE id=?""",
            (a.asset_domain,a.asset_code,a.entity,a.category,a.status,a.brand,a.name,a.model,a.serial_number,max(1,a.quantity),
             a.channel,a.price,a.issue_date,a.current_user,a.department,a.location,a.receive_date,a.accessories,
             a.notes,a.return_date,a.change_date,a.previous_user,max(1,a.depreciation_years),a.residual_rate,aid))
        diffs = []
        if old["asset_domain"] != a.asset_domain: diffs.append(f"模块:{old['asset_domain']}→{a.asset_domain}")
        if old["status"] != a.status: diffs.append(f"状态:{old['status']}→{a.status}")
        if old["current_user"] != a.current_user: diffs.append(f"使用人:{old['current_user'] or '无'}→{a.current_user or '无'}")
        if old["department"] != a.department: diffs.append(f"部门:{old['department'] or '无'}→{a.department or '无'}")
        if diffs:
            c.execute("INSERT INTO asset_history(asset_id,asset_code,action,from_user,to_user,to_department,action_date,operator,notes) VALUES(?,?,?,?,?,?,?,?,?)",
                      (aid, a.asset_code, "编辑修改", old["current_user"], a.current_user, a.department, datetime.date.today().isoformat(), user["username"], "；".join(diffs)))
    return {"ok": True}

@app.post("/api/assets/batch")
def batch_assets(b: BatchIn, user=Depends(require_admin)):
    if not b.ids: return {"ok": True, "count": 0}
    ph = ",".join(["?"]*len(b.ids))
    with get_conn() as c:
        if b.delete:
            c.execute(f"DELETE FROM assets WHERE id IN ({ph})", b.ids)
            return {"ok": True, "count": len(b.ids)}
        sets, vals = [], []
        if b.asset_domain: sets.append("asset_domain=?"); vals.append(b.asset_domain)
        if b.status: sets.append("status=?"); vals.append(b.status)
        if b.department: sets.append("department=?"); vals.append(b.department)
        if b.location: sets.append("location=?"); vals.append(b.location)
        if b.depreciation_years: sets.append("depreciation_years=?"); vals.append(max(1, b.depreciation_years))
        if b.residual_rate is not None: sets.append("residual_rate=?"); vals.append(b.residual_rate)
        if sets:
            c.execute(f"UPDATE assets SET {','.join(sets)} WHERE id IN ({ph})", vals + b.ids)
    return {"ok": True, "count": len(b.ids)}

@app.post("/api/assets/{aid}/transfer")
def transfer(aid: int, t: TransferIn, user=Depends(require_admin)):
    dt = t.action_date or datetime.date.today().isoformat()
    with get_conn() as c:
        r = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
        if not r: raise HTTPException(404, "资产不存在")
        st = {"领用":"使用中","变更使用人":"使用中","归还入库":"闲置","送修":"维修中","报废":"已报废"}.get(t.action, r["status"])
        nu, nd = ("", "") if t.action in ("归还入库","报废") else (t.to_user, t.to_department)
        nl = t.to_location or r["location"]
        c.execute("UPDATE assets SET status=?,current_user=?,department=?,location=?,previous_user=?,change_date=? WHERE id=?",
                  (st, nu, nd, nl, r["current_user"], dt, aid))
        c.execute("INSERT INTO asset_history(asset_id,asset_code,action,from_user,to_user,to_department,action_date,operator,notes) VALUES(?,?,?,?,?,?,?,?,?)",
                  (aid, r["asset_code"], t.action, r["current_user"], nu or "资产库", nd, dt, user["username"], t.notes))
    return {"ok": True}

@app.delete("/api/assets/{aid}")
def del_asset(aid: int, user=Depends(require_admin)):
    with get_conn() as c: c.execute("DELETE FROM assets WHERE id=?", (aid,))
    return {"ok": True}

@app.get("/api/depreciation")
def depreciation_report(domain: str = "", category: str = "", q: str = "", as_of: str = "", user=Depends(require_user)):
    as_of_dt = None
    if as_of:
        try: as_of_dt = datetime.date.fromisoformat(as_of)
        except ValueError: pass
    allowed = get_allowed_domains(user["username"])
    if not allowed or (domain and domain not in allowed):
        return {"as_of": (as_of_dt or datetime.date.today()).isoformat(), "summary": {"orig": 0, "acc": 0, "net": 0, "monthly": 0, "count": 0}, "items": []}
    wh, ps = [f"COALESCE(asset_domain,'IT资产') IN ({','.join(['?']*len(allowed))})"], list(allowed)
    if domain: wh.append("asset_domain=?"); ps.append(domain)
    if category: wh.append("category=?"); ps.append(category)
    if q.strip():
        kw = f"%{q.strip()}%"
        wh.append("(asset_code LIKE ? OR name LIKE ? OR brand LIKE ? OR current_user LIKE ? OR department LIKE ?)")
        ps.extend([kw]*5)
    sql = "SELECT * FROM assets " + ("WHERE " + " AND ".join(wh) if wh else "") + " ORDER BY asset_domain, category, asset_code"
    items = []
    tot_orig = tot_acc = tot_net = tot_mon = 0.0
    with get_conn() as c:
        for r in c.execute(sql, ps).fetchall():
            d = dict(r)
            dep = calc_depreciation(d, as_of_dt)
            d["dep"] = dep
            items.append(d)
            if d.get("price"): tot_orig += float(d["price"])
            tot_acc += dep["accumulated_dep"]
            tot_net += dep["net_value"]
            if dep["dep_status"] in ("正常折旧中", "即将提足"): tot_mon += dep["monthly_dep"]
    return {
        "as_of": (as_of_dt or datetime.date.today()).isoformat(),
        "summary": {"orig": round(tot_orig,2), "acc": round(tot_acc,2), "net": round(tot_net,2), "monthly": round(tot_mon,2), "count": len(items)},
        "items": items
    }

@app.get("/api/depreciation/export")
def export_depreciation(domain: str = "", as_of: str = "", user=Depends(require_user)):
    rep = depreciation_report(domain=domain, as_of=as_of, user=user)
    wb = openpyxl.Workbook(); ws = wb.active; ws.title = "资产折旧明细表"
    ws.append(["资产模块","资产编号","分类","品牌名称","型号","使用人","部门","启用日期","原值(元)","折旧年限(年)","残值率(%)","预计残值","已用月数/总月数","月折旧额","累计折旧","当前净值","折旧状态"])
    for a in rep["items"]:
        d = a["dep"]
        ws.append([a["asset_domain"], a["asset_code"], a["category"], f"{a['brand']} {a['name']}", a["model"],
                   a["current_user"], a["department"], d["start_date"], a["price"], d["years"], d["residual_rate"],
                   d["residual_value"], f"{d['months_used']}/{d['months_total']}", d["monthly_dep"], d["accumulated_dep"], d["net_value"], d["dep_status"]])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    fn = f"ITAdmin_资产折旧报表_{rep['as_of']}.xlsx"
    return StreamingResponse(iter([buf.read()]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             headers={"Content-Disposition": f"attachment; filename=\"depreciation.xlsx\"; filename*=UTF-8''{quote(fn)}"})

@app.get("/api/inventory/tasks")
def list_inv_tasks(user=Depends(require_user)):
    with get_conn() as c:
        tasks = [dict(r) for r in c.execute("SELECT * FROM inventory_tasks ORDER BY id DESC").fetchall()]
        for t in tasks:
            st = dict(c.execute("""SELECT COUNT(*) total,
                SUM(CASE WHEN check_status!='未盘点' THEN 1 ELSE 0 END) checked,
                SUM(CASE WHEN check_status='在库正常' THEN 1 ELSE 0 END) ok_cnt,
                SUM(CASE WHEN check_status='盘亏' THEN 1 ELSE 0 END) loss_cnt,
                SUM(CASE WHEN check_status IN ('信息不符','已损坏') THEN 1 ELSE 0 END) warn_cnt
                FROM inventory_items WHERE task_id=?""", (t["id"],)).fetchone())
            t["stats"] = {k: (v or 0) for k, v in st.items()}
    return {"items": tasks}

@app.post("/api/inventory/tasks")
def create_inv_task(p: InvTaskIn, user=Depends(require_admin)):
    if not p.title.strip(): raise HTTPException(400, "请输入盘点任务名称")
    wh, ps = ["status != '已报废'"], []
    if p.scope_domain: wh.append("asset_domain=?"); ps.append(p.scope_domain)
    if p.scope_department: wh.append("department=?"); ps.append(p.scope_department)
    with get_conn() as c:
        cur = c.execute("INSERT INTO inventory_tasks(title,scope_domain,scope_department,created_by) VALUES(?,?,?,?)",
                        (p.title.strip(), p.scope_domain, p.scope_department, user["username"]))
        tid = cur.lastrowid
        assets = c.execute(f"SELECT * FROM assets WHERE {' AND '.join(wh)} ORDER BY asset_domain, category, asset_code", ps).fetchall()
        for a in assets:
            c.execute("""INSERT INTO inventory_items(task_id,asset_id,asset_domain,asset_code,category,name,model,
                         serial_number,expected_user,expected_department,expected_location)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                      (tid, a["id"], a["asset_domain"], a["asset_code"], a["category"], f"{a['brand']} {a['name']}".strip(),
                       a["model"], a["serial_number"], a["current_user"], a["department"], a["location"]))
    return {"ok": True, "id": tid, "count": len(assets)}

@app.get("/api/inventory/tasks/{tid}/items")
def get_inv_items(tid: int, q: str = "", status: str = "", user=Depends(require_user)):
    wh, ps = ["task_id=?"], [tid]
    if status: wh.append("check_status=?"); ps.append(status)
    if q.strip():
        kw = f"%{q.strip()}%"
        wh.append("(asset_code LIKE ? OR name LIKE ? OR serial_number LIKE ? OR expected_user LIKE ? OR expected_department LIKE ?)")
        ps.extend([kw]*5)
    with get_conn() as c:
        task = c.execute("SELECT * FROM inventory_tasks WHERE id=?", (tid,)).fetchone()
        if not task: raise HTTPException(404, "盘点任务不存在")
        items = [dict(r) for r in c.execute(f"SELECT * FROM inventory_items WHERE {' AND '.join(wh)} ORDER BY CASE WHEN check_status='未盘点' THEN 0 ELSE 1 END, id", ps).fetchall()]
    return {"task": dict(task), "items": items}

@app.post("/api/inventory/items/{iid}/check")
def check_inv_item(iid: int, p: InvCheckIn, user=Depends(require_admin)):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    with get_conn() as c:
        c.execute("UPDATE inventory_items SET check_status=?, actual_note=?, checked_by=?, checked_at=? WHERE id=?",
                  (p.check_status, p.actual_note, user["username"], now, iid))
    return {"ok": True}

@app.post("/api/inventory/tasks/{tid}/scan")
def scan_inv_item(tid: int, p: InvScanIn, user=Depends(require_admin)):
    kw = p.keyword.strip()
    if not kw: raise HTTPException(400, "请输入资产编号或序列号")
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    with get_conn() as c:
        row = c.execute("SELECT * FROM inventory_items WHERE task_id=? AND (asset_code=? OR serial_number=?) LIMIT 1", (tid, kw, kw)).fetchone()
        if not row:
            row = c.execute("SELECT * FROM inventory_items WHERE task_id=? AND (asset_code LIKE ? OR serial_number LIKE ?) LIMIT 1", (tid, f"%{kw}%", f"%{kw}%")).fetchone()
        if not row: raise HTTPException(404, f"当前盘点单中未找到编号/序列号：{kw}")
        c.execute("UPDATE inventory_items SET check_status='在库正常', checked_by=?, checked_at=? WHERE id=?", (user["username"], now, row["id"]))
        return {"ok": True, "item": dict(row)}

@app.post("/api/inventory/tasks/{tid}/finish")
def finish_inv_task(tid: int, user=Depends(require_admin)):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    with get_conn() as c:
        c.execute("UPDATE inventory_tasks SET status='已完成', finished_at=? WHERE id=?", (now, tid))
    return {"ok": True}

@app.delete("/api/inventory/tasks/{tid}")
def del_inv_task(tid: int, user=Depends(require_admin)):
    with get_conn() as c: c.execute("DELETE FROM inventory_tasks WHERE id=?", (tid,))
    return {"ok": True}

@app.get("/api/inventory/tasks/{tid}/export")
def export_inv_task(tid: int, user=Depends(require_user)):
    with get_conn() as c:
        task = c.execute("SELECT * FROM inventory_tasks WHERE id=?", (tid,)).fetchone()
        if not task: raise HTTPException(404, "盘点任务不存在")
        items = [dict(r) for r in c.execute("SELECT * FROM inventory_items WHERE task_id=? ORDER BY id", (tid,)).fetchall()]
    wb = openpyxl.Workbook(); ws = wb.active; ws.title = "资产盘点报告"
    ws.append(["盘点状态","资产模块","资产编号","分类","设备名称","型号","序列号","账面使用人","账面部门","账面位置","盘点备注","盘点人","盘点时间"])
    for x in items:
        ws.append([x["check_status"],x["asset_domain"],x["asset_code"],x["category"],x["name"],x["model"],x["serial_number"],
                   x["expected_user"],x["expected_department"],x["expected_location"],x["actual_note"],x["checked_by"],x["checked_at"]])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    fn = f"盘点报告_{task['title']}.xlsx"
    return StreamingResponse(iter([buf.read()]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             headers={"Content-Disposition": f"attachment; filename=\"inventory.xlsx\"; filename*=UTF-8''{quote(fn)}"})

@app.get("/api/history")
def history(q: str = "", user=Depends(require_user)):
    wh, ps = "", []
    if q.strip():
        kw = f"%{q.strip()}%"
        wh = "WHERE h.asset_code LIKE ? OR h.from_user LIKE ? OR h.to_user LIKE ? OR h.notes LIKE ? OR a.name LIKE ?"
        ps = [kw]*5
    with get_conn() as c:
        return {"items": [dict(r) for r in c.execute(f"SELECT h.*, a.name asset_name FROM asset_history h LEFT JOIN assets a ON a.id=h.asset_id {wh} ORDER BY h.id DESC LIMIT 300", ps).fetchall()]}

@app.get("/api/roster")
def get_roster(q: str = "", rtype: str = "", user=Depends(require_user)):
    wh, ps = [], []
    if rtype: wh.append("roster_type=?"); ps.append(rtype)
    if q.strip():
        kw = f"%{q.strip()}%"
        wh.append("(person_name LIKE ? OR device_info LIKE ? OR model_detail LIKE ? OR serial_number LIKE ? OR notes LIKE ?)")
        ps.extend([kw]*5)
    sql = "SELECT * FROM special_roster " + ("WHERE " + " AND ".join(wh) if wh else "") + " ORDER BY id ASC"
    with get_conn() as c: return {"items": [dict(r) for r in c.execute(sql, ps).fetchall()]}

@app.get("/api/roster/template")
def api_roster_template(user=Depends(require_user)):
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "特殊自备名单导入模板"

    headers = [
        ("类别", 20), ("姓名", 14), ("设备/情况说明", 24),
        ("型号明细", 26), ("序列号", 22), ("备注", 30),
    ]
    h_fill = PatternFill(start_color="111827", end_color="111827", fill_type="solid")
    h_font = Font(name="Microsoft YaHei", size=10, bold=True, color="FFFFFF")
    s_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    s_font = Font(name="Microsoft YaHei", size=10, color="475569")
    thin = Side(style="thin", color="CBD5E1")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    for i, (label, width) in enumerate(headers, 1):
        c = ws.cell(row=1, column=i, value=label)
        c.fill, c.font, c.border = h_fill, h_font, border
        c.alignment = Alignment(horizontal="center", vertical="center")
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.row_dimensions[1].height = 24
    ws.freeze_panes = "A2"

    sample = ["自备电脑名单", "张三", "自带办公笔记本", "MacBook Air M3 16G", "C02XXXX01", "示例行（导入前请删除）"]
    for i, val in enumerate(sample, 1):
        c = ws.cell(row=2, column=i, value=val)
        c.fill, c.font, c.border = s_fill, s_font, border
        c.alignment = Alignment(horizontal="center" if i in (1, 2) else "left", vertical="center")
    ws.row_dimensions[2].height = 21

    ws2 = wb.create_sheet("填写说明")
    notes = [
        ("字段 / 规则", "填写说明"),
        ("表头规范", "请勿修改或删除第 1 行表头列名；第 2 行为填写示例（导入时系统会自动跳过示例行，建议填表前删除）。"),
        ("类别", "可选值：特殊情况/报销设备、公司设备名单、自备电脑名单（留空默认归入「自备电脑名单」）。"),
        ("姓名（必填）", "请填写员工真实姓名，姓名为空的行将被自动忽略。"),
        ("设备/情况说明", "例如：自带办公笔记本、国兴资产、个人报销电脑等。"),
        ("型号明细 / 序列号", "建议尽量补全设备型号与 S/N 序列号，方便离职交接核对。"),
    ]
    for r_i, (k, v) in enumerate(notes, 1):
        c1, c2 = ws2.cell(row=r_i, column=1, value=k), ws2.cell(row=r_i, column=2, value=v)
        c1.border = c2.border = border
        if r_i == 1:
            c1.fill = c2.fill = h_fill
            c1.font = c2.font = h_font
        else:
            c1.font = Font(name="Microsoft YaHei", size=10, bold=True, color="111827")
            c2.font = Font(name="Microsoft YaHei", size=10, color="334155")
    ws2.column_dimensions["A"].width = 20
    ws2.column_dimensions["B"].width = 72
    ws2.row_dimensions[1].height = 24

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    fn = "ITAdmin_特殊自备名单导入模板.xlsx"
    return StreamingResponse(
        iter([buf.read()]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=\"roster_template.xlsx\"; filename*=UTF-8''{quote(fn)}", "X-Accel-Buffering": "no"},
    )

@app.post("/api/roster/import")
async def api_roster_import(file: UploadFile = File(...), clear: bool = Form(False), user=Depends(require_admin)):
    with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tmp:
        tmp.write(await file.read())
        p = tmp.name
    cnt = 0
    try:
        wb = openpyxl.load_workbook(p, data_only=True)
        with get_conn() as conn:
            if clear:
                conn.execute("DELETE FROM special_roster")
            for sname in wb.sheetnames:
                if sname in ("Sheet1", "填写说明"):
                    continue
                rows = list(wb[sname].iter_rows(values_only=True))
                hidx, cmap = -1, {}
                for i, r in enumerate(rows[:5]):
                    ts = [s_val(x) for x in r]
                    if any("姓名" in t for t in ts):
                        hidx = i
                        for j, t in enumerate(ts):
                            if "类别" in t and "type" not in cmap: cmap["type"] = j
                            elif "姓名" in t and "name" not in cmap: cmap["name"] = j
                            elif ("设备" in t or "情况" in t) and "dev" not in cmap: cmap["dev"] = j
                            elif "型号" in t and "mod" not in cmap: cmap["mod"] = j
                            elif ("序列号" in t or "SN" in t.upper()) and "sn" not in cmap: cmap["sn"] = j
                            elif "备注" in t and "note" not in cmap: cmap["note"] = j
                        break
                if hidx < 0:
                    continue
                for r in rows[hidx + 1:]:
                    g = lambda k: s_val(r[cmap[k]]) if k in cmap and cmap[k] < len(r) else ""
                    note = g("note")
                    if "示例行（导入前请删除）" in note:
                        continue
                    pname = g("name")
                    if not pname:
                        continue
                    raw_t = g("type")
                    if "公司" in raw_t:
                        rtype = "公司设备名单"
                    elif "特殊" in raw_t or "报销" in raw_t:
                        rtype = "特殊情况/报销设备"
                    elif "自备" in raw_t or not raw_t:
                        rtype = "自备电脑名单"
                    else:
                        rtype = raw_t
                    sn = re.sub(r"^S/N[：:]\s*", "", g("sn"), flags=re.I)
                    conn.execute(
                        "INSERT INTO special_roster(roster_type,person_name,device_info,model_detail,serial_number,notes) VALUES(?,?,?,?,?,?)",
                        (rtype, pname, g("dev"), g("mod"), sn, note),
                    )
                    cnt += 1
    finally:
        os.remove(p)
    return {"ok": True, "imported": cnt}

@app.post("/api/roster")
def add_roster(r: RosterIn, user=Depends(require_admin)):
    with get_conn() as c:
        c.execute("INSERT INTO special_roster(roster_type,person_name,device_info,model_detail,serial_number,notes) VALUES(?,?,?,?,?,?)",
                  (r.roster_type, r.person_name, r.device_info, r.model_detail, r.serial_number, r.notes))
    return {"ok": True}

@app.put("/api/roster/{rid}")
def upd_roster(rid: int, r: RosterIn, user=Depends(require_admin)):
    with get_conn() as c:
        c.execute("UPDATE special_roster SET roster_type=?,person_name=?,device_info=?,model_detail=?,serial_number=?,notes=? WHERE id=?",
                  (r.roster_type, r.person_name, r.device_info, r.model_detail, r.serial_number, r.notes, rid))
    return {"ok": True}

@app.delete("/api/roster/{rid}")
def del_roster(rid: int, user=Depends(require_admin)):
    with get_conn() as c: c.execute("DELETE FROM special_roster WHERE id=?", (rid,))
    return {"ok": True}

@app.post("/api/import")
async def api_import(file: UploadFile = File(...), clear: bool = Form(False), user=Depends(require_admin)):
    with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as tmp:
        tmp.write(await file.read()); p = tmp.name
    try: return import_xlsx(p, clear, user["username"])
    finally: os.remove(p)

@app.get("/api/export")
def api_export(user=Depends(require_user)):
    wb = openpyxl.Workbook()
    cols = ["资产模块","状态","资产编号","归属主体","分类","品牌","名称","型号","序列号","数量","购货渠道","购入价格","折旧年限","残值率%","当前净值","发放时间","当前使用人","部门","位置/楼层","领用日期","配件","备注"]
    allowed = get_allowed_domains(user["username"])
    with get_conn() as c:
        if not allowed:
            rows = []
        else:
            ph_d = ",".join(["?"]*len(allowed))
            rows = [dict(r) for r in c.execute(f"SELECT * FROM assets WHERE COALESCE(asset_domain,'IT资产') IN ({ph_d}) ORDER BY asset_domain, category, asset_code, id", allowed).fetchall()]
        hrows = [dict(r) for r in c.execute("SELECT * FROM asset_history ORDER BY id DESC").fetchall()]
    ws = wb.active; ws.title = "全部资产总表"; ws.append(cols)
    by_dom = defaultdict(list)
    for r in rows:
        dep = calc_depreciation(r)
        line = [r["asset_domain"],r["status"],r["asset_code"],r["entity"],r["category"],r["brand"],r["name"],r["model"],
                r["serial_number"],r["quantity"],r["channel"],r["price"],dep["years"],dep["residual_rate"],dep["net_value"],
                r["issue_date"],r["current_user"],r["department"],r["location"],r["receive_date"],r["accessories"],r["notes"]]
        ws.append(line); by_dom[r["asset_domain"] or "IT资产"].append(line)
    for dom, lines in by_dom.items():
        s = wb.create_sheet(dom[:31]); s.append(cols)
        for l in lines: s.append(l)
    hs = wb.create_sheet("流转变更记录"); hs.append(["日期","资产编号","操作","原使用人","现使用人","现部门","操作人","备注"])
    for h in hrows: hs.append([h["action_date"],h["asset_code"],h["action"],h["from_user"],h["to_user"],h["to_department"],h.get("operator",""),h["notes"]])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    fn = f"ITAdmin_资产台账_{datetime.date.today().strftime('%Y%m%d')}.xlsx"
    return StreamingResponse(iter([buf.read()]), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             headers={"Content-Disposition": f"attachment; filename=\"assets.xlsx\"; filename*=UTF-8''{quote(fn)}"})

@app.get("/api/backup")
def api_backup(user=Depends(require_admin)):
    return FileResponse(DB_PATH, filename=f"assets_{datetime.date.today().strftime('%Y%m%d')}.db")

import socket, time

ALLOWED_PROBE_HOSTS = {
    "203.0.113.2", "10.0.100.1", "10.0.120.1", "10.0.120.100", "10.0.30.1",
    "10.0.121.2", "10.0.120.3", "10.0.121.4", "10.0.121.5", "10.0.120.6",
    "10.0.121.7", "10.0.120.8", "10.0.121.9", "10.0.120.10", "10.0.121.11", "10.0.120.12"
}

@app.get("/api/net/probe")
def net_probe(host: str, port: int = 22, user=Depends(require_user)):
    if host not in ALLOWED_PROBE_HOSTS or port < 1 or port > 65535:
        raise HTTPException(400, "仅允许检测台账内已登记的网络设备地址")
    ports = [port] + [p for p in (443, 80, 22, 23) if p != port]
    for p in ports:
        t0 = time.time()
        try:
            with socket.create_connection((host, p), timeout=6.0):
                return {"online": True, "ms": int((time.time() - t0) * 1000), "port": p}
        except Exception:
            continue
    return {"online": False, "ms": None, "port": None}
from concurrent.futures import ThreadPoolExecutor
import urllib.request, urllib.error

NET_TARGETS = [
    {"id": "fw", "group": "核心骨干", "name": "CORP-FW 防火墙", "host": "10.0.100.1", "ports": [8443, 443, 22]},
    {"id": "core", "group": "核心骨干", "name": "CORP-Core-A 核心堆叠", "host": "10.0.120.1", "ports": [22, 443, 80]},
    {"id": "ac", "group": "核心骨干", "name": "AC650-128AP 无线控制器", "host": "10.0.120.100", "ports": [443, 8444, 22, 80]},
    {"id": "apgw", "group": "核心骨干", "name": "AP管理网关 (Vlan30 · 61台AP)", "host": "10.0.30.1", "ports": [443, 22, 80, 5246]},
    {"id": "dns1", "group": "外网线路", "name": "电信主 DNS", "host": "219.141.136.10", "ports": [53]},
    {"id": "dns2", "group": "外网线路", "name": "电信备 DNS", "host": "219.141.140.10", "ports": [53]},
    {"id": "ali", "group": "外网线路", "name": "公网连通 (223.5.5.5)", "host": "223.5.5.5", "ports": [53, 443]},
    {"id": "sw1", "group": "接入交换机", "name": "B1F-POE (B1)", "host": "10.0.120.3", "ports": [443, 22, 80]},
    {"id": "sw2", "group": "接入交换机", "name": "2F-SW-1 (2F数据)", "host": "10.0.121.4", "ports": [443, 22, 80]},
    {"id": "sw3", "group": "接入交换机", "name": "2F-SW-2 (2F数据)", "host": "10.0.121.5", "ports": [443, 22, 80]},
    {"id": "sw4", "group": "接入交换机", "name": "2F-POE (2F无线)", "host": "10.0.120.6", "ports": [443, 22, 80]},
    {"id": "sw5", "group": "接入交换机", "name": "3F-SW (3F数据)", "host": "10.0.121.7", "ports": [443, 22, 80]},
    {"id": "sw6", "group": "接入交换机", "name": "3F-POE (3F无线)", "host": "10.0.120.8", "ports": [443, 22, 80]},
    {"id": "sw7", "group": "接入交换机", "name": "CORP-4F-SW (4F数据)", "host": "10.0.121.9", "ports": [443, 22, 80]},
    {"id": "sw8", "group": "接入交换机", "name": "CORP-4F-POE (4F无线)", "host": "10.0.120.10", "ports": [443, 22, 80]},
    {"id": "sw9", "group": "接入交换机", "name": "5F-SW (5F数据)", "host": "10.0.121.11", "ports": [443, 22, 80]},
    {"id": "sw10", "group": "接入交换机", "name": "5F-POE (5F无线)", "host": "10.0.120.12", "ports": [443, 22, 80]},
    {"id": "prt1", "group": "网络打印机", "name": "一层打印机", "host": "10.0.16.11", "ports": [80, 9100, 80, 443]},
    {"id": "prt2", "group": "网络打印机", "name": "二层A区打印机", "host": "10.0.16.21", "ports": [80, 9100, 80, 443]},
    {"id": "prt3", "group": "网络打印机", "name": "二层B区打印机", "host": "10.0.26.22", "ports": [80, 9100, 80, 443]},
    {"id": "prt6", "group": "网络打印机", "name": "三层打印机", "host": "10.0.16.31", "ports": [80, 9100, 80, 443]},
    {"id": "prt4", "group": "网络打印机", "name": "四层打印机", "host": "10.0.16.41", "ports": [80, 9100, 80, 443]},
    {"id": "prt5", "group": "网络打印机", "name": "五层打印机", "host": "10.0.16.51", "ports": [80, 9100, 80, 443]},
]

def _probe_item(item):
    for p in item["ports"]:
        t0 = time.time()
        try:
            with socket.create_connection((item["host"], p), timeout=6.0):
                return {**item, "online": True, "port": p, "ms": int((time.time() - t0) * 1000)}
        except Exception:
            continue
    return {**item, "online": False, "port": None, "ms": None}

@app.get("/api/net/health-check")
def net_health_check(user=Depends(require_user)):
    with ThreadPoolExecutor(max_workers=24) as ex:
        results = list(ex.map(_probe_item, NET_TARGETS))
    res = {"checked_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "items": results, "online": sum(1 for x in results if x["online"]), "total": len(results)}; NET_CACHE["health"] = res; return res

@app.get("/api/net/speedtest")
def net_speedtest(user=Depends(require_user)):
    pub_ip = "未知"
    for ip_url in ("https://myip.ipip.net/s", "https://api.ipify.org", "http://ip-api.com/line/?fields=query"):
        try:
            req = urllib.request.Request(ip_url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=2.5) as r:
                txt = r.read(64).decode("utf-8", errors="ignore").strip()
                if txt: pub_ip = txt; break
        except Exception:
            continue
    speed_urls = [
        ("腾讯高速CDN", "https://dldir1.qq.com/weixin/Windows/WeChatSetup.exe"),
        ("腾讯V6高速CDN", "https://dldir1v6.qq.com/weixin/Universal/Windows/WeChatWin.exe"),
        ("阿里云镜像节点", "https://mirrors.aliyun.com/debian/ls-lR.gz"),
        ("清华源镜像节点", "https://mirrors.tuna.tsinghua.edu.cn/debian/ls-lR.gz"),
        ("Cloudflare节点", "https://speed.cloudflare.com/__down?bytes=30000000"),
    ]
    for node_name, url in speed_urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            t0 = time.time()
            total = 0
            with urllib.request.urlopen(req, timeout=4) as r:
                while True:
                    chunk = r.read(131072)
                    if not chunk: break
                    total += len(chunk)
                    if time.time() - t0 >= 3.0 or total >= 50 * 1024 * 1024: break
            elapsed = max(0.05, time.time() - t0)
            mbps = round((total * 8) / elapsed / 1_000_000, 2)
            mbs = round(total / elapsed / 1_048_576, 2)
            res = {"ok": True, "public_ip": pub_ip, "node": node_name, "mbps": mbps, "mbs": mbs, "bytes_mb": round(total/1_048_576, 2), "sec": round(elapsed, 2)}; NET_CACHE["speed"] = res; return res
        except Exception:
            continue
    return {"ok": False, "public_ip": pub_ip, "node": "测速节点暂不可达", "mbps": 0, "mbs": 0}
def _scan_ap_ip(ip):
    t0 = time.time()
    for port in (22, 80, 443):
        try:
            with socket.create_connection((ip, port), timeout=0.35):
                return {"ip": ip, "online": True, "ms": int((time.time() - t0) * 1000), "method": f":{port}"}
        except ConnectionRefusedError:
            return {"ip": ip, "online": True, "ms": int((time.time() - t0) * 1000), "method": "在线"}
        except Exception:
            break
    return None

@app.get("/api/net/ap-scan")
def net_ap_scan(user=Depends(require_user)):
    ips = [f"10.0.30.{i}" for i in range(2, 255)]
    with ThreadPoolExecutor(max_workers=64) as ex:
        found = [r for r in ex.map(_scan_ap_ip, ips) if r]
    found.sort(key=lambda x: int(x["ip"].split(".")[-1]))
    res = {"expected": 61, "online_count": len(found), "checked_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "items": found}; NET_CACHE["ap"] = res; return res
import json, ssl

class DoorCfgIn(BaseModel):
    api_url: str = "https://door.example.com/device/1/200/devices?state=0&communityId=YOUR_COMMUNITY_ID"
    method: str = "GET"
    client_id: str = "YOUR_CLIENT_ID"
    auth_token: str = ""
    body_json: str = "{}"
    login_user: str = ""
    login_pass: str = ""

def _extract_door_list(obj):
    if isinstance(obj, list): return obj
    if not isinstance(obj, dict): return []
    for k in ("records", "list", "rows", "items", "data"):
        v = obj.get(k)
        if isinstance(v, list): return v
        if isinstance(v, dict):
            res = _extract_door_list(v)
            if res: return res
    return []

def _parse_door_item(x):
    if not isinstance(x, dict): return {"name": str(x), "sn": "", "location": "", "online": False, "raw_status": "未知"}
    alias = x.get("deviceName") or x.get("doorName") or x.get("name") or x.get("alias") or ""
    parts = [v for v in (x.get("buildingName"), x.get("unitName")) if v]
    if x.get("deviceNumber"): parts.append("门口机" + str(x["deviceNumber"]))
    name = alias or (" - ".join(parts) if parts else "未命名门禁")
    sn = x.get("uid") or x.get("deviceSn") or x.get("sn") or ""
    loc = x.get("areaName") or x.get("communityName") or ""
    is_on = bool(x["mqttState"]) if "mqttState" in x and x["mqttState"] is not None else str(x.get("online", "")).lower() in ("1", "true", "online", "在线")
    return {"name": str(name), "sn": str(sn), "location": str(loc), "online": is_on, "raw_status": "在线" if is_on else "离线"}
def _find_token(obj):
    if isinstance(obj, str) and obj.startswith("eyJ"): return obj
    if isinstance(obj, dict):
        for k in ("access_token", "accessToken", "token", "jwt", "value"):
            v = obj.get(k)
            if isinstance(v, str) and len(v) > 20: return v
        for v in obj.values():
            res = _find_token(v)
            if res: return res
    return ""

def _refresh_door_token(client_id: str, username: str, password: str) -> str:
    url = "https://door.example.com/client/anon/token"
    payload = json.dumps({"username": username, "password": password}).encode("utf-8")
    headers = {"Content-Type": "application/json;charset=UTF-8", "Accept": "application/json", "User-Agent": "Mozilla/5.0"}
    if client_id: headers["client_id"] = client_id
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    tok = _find_token(data)
    if not tok: raise RuntimeError("登录接口未返回有效 Token")
    return tok if tok.startswith("Bearer ") else f"Bearer {tok}"

@app.get("/api/net/door-config")
def get_door_cfg(user=Depends(require_user)):
    with get_conn() as c:
        r = c.execute("SELECT api_url, method, client_id, auth_token, body_json, COALESCE(login_user,'') login_user, COALESCE(login_pass,'') login_pass FROM door_config WHERE id=1").fetchone()
    if r: return dict(r)
    return {"api_url": "https://door.example.com/device/1/200/devices?state=0&communityId=YOUR_COMMUNITY_ID",
            "method": "GET", "client_id": "YOUR_CLIENT_ID", "auth_token": "", "body_json": "{}", "login_user": "", "login_pass": ""}

@app.post("/api/net/door-config")
def save_door_cfg(p: DoorCfgIn, user=Depends(require_admin)):
    with get_conn() as c:
        c.execute("""INSERT INTO door_config(id, api_url, method, client_id, auth_token, body_json, login_user, login_pass)
                     VALUES(1, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(id) DO UPDATE SET api_url=excluded.api_url, method=excluded.method,
                     client_id=excluded.client_id, auth_token=excluded.auth_token, body_json=excluded.body_json,
                     login_user=excluded.login_user, login_pass=excluded.login_pass""",
                  (p.api_url.strip(), p.method.upper(), p.client_id.strip(), p.auth_token.strip(), p.body_json.strip() or "{}", p.login_user.strip(), p.login_pass.strip()))
    return {"ok": True}

@app.get("/api/net/door-status")
def get_door_status(user=Depends(require_user)):
    with get_conn() as c:
        r = c.execute("SELECT * FROM door_config WHERE id=1").fetchone()
    if not r or not (r["api_url"] or "").strip():
        return {"configured": False, "items": [], "msg": "尚未配置门禁只读抓取接口，请先点击「⚙️ 配置接口」填写"}
    cfg = dict(r)
    tok = (cfg.get("auth_token") or "").strip()
    lu, lp = (cfg.get("login_user") or "").strip(), (cfg.get("login_pass") or "").strip()
    cid = (cfg.get("client_id") or "YOUR_CLIENT_ID").strip()
    ctx = ssl.create_default_context()

    def _fetch(cur_tok):
        headers = {"User-Agent": "Mozilla/5.0", "Accept": "application/json", "Content-Type": "application/json"}
        if cid: headers["client_id"] = cid
        if cur_tok: headers["Authorization"] = cur_tok
        data = (cfg.get("body_json") or "{}").encode("utf-8") if (cfg.get("method") or "GET").upper() == "POST" else None
        req = urllib.request.Request(cfg["api_url"], data=data, headers=headers, method=(cfg.get("method") or "GET").upper())
        with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))

    try:
        if not tok and lu and lp:
            tok = _refresh_door_token(cid, lu, lp)
            with get_conn() as c: c.execute("UPDATE door_config SET auth_token=? WHERE id=1", (tok,))
        try:
            parsed = _fetch(tok)
        except urllib.error.HTTPError as he:
            if he.code in (401, 403) and lu and lp:
                tok = _refresh_door_token(cid, lu, lp)
                with get_conn() as c: c.execute("UPDATE door_config SET auth_token=? WHERE id=1", (tok,))
                parsed = _fetch(tok)
            else:
                raise
        items = [_parse_door_item(x) for x in _extract_door_list(parsed)]
        on_cnt = sum(1 for x in items if x["online"])
        res = {"configured": True, "ok": True, "total": len(items), "online": on_cnt, "checked_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "items": items}; NET_CACHE["door"] = res; return res
    except Exception as e:
        return {"configured": True, "ok": False, "items": [], "msg": f"抓取失败：{e}"}
import smtplib, threading
from email.mime.text import MIMEText
from email.header import Header

class RenewalIn(BaseModel):
    title: str
    category: str = "网络专线"
    vendor: str = ""
    contact: str = ""
    start_date: str = ""
    expire_date: str = ""
    remind_days: int = 30
    cost: Optional[float] = None
    cycle: str = "年付"
    status: str = "生效中"
    notes: str = ""

class MailCfgIn(BaseModel):
    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 465
    use_ssl: bool = True
    smtp_user: str = ""
    smtp_pass: str = ""
    to_emails: str = ""
    check_hour: int = 9
    workday_only: bool = False

_CN_HOLIDAY_MEM = {}
_CN_HOLIDAY_BUILTIN_2026 = {
    # 2026年国务院法定节假日(True=放假)与调休补班(False=上班)
    "2026-01-01": True, "2026-01-02": True, "2026-01-03": True, "2026-01-04": False,
    "2026-02-14": False, "2026-02-15": True, "2026-02-16": True, "2026-02-17": True, "2026-02-18": True,
    "2026-02-19": True, "2026-02-20": True, "2026-02-21": True, "2026-02-22": True, "2026-02-23": True, "2026-02-28": False,
    "2026-04-04": True, "2026-04-05": True, "2026-04-06": True,
    "2026-05-01": True, "2026-05-02": True, "2026-05-03": True, "2026-05-04": True, "2026-05-05": True, "2026-05-09": False,
    "2026-06-19": True, "2026-06-20": True, "2026-06-21": True,
    "2026-09-20": False, "2026-09-25": True, "2026-09-26": True, "2026-09-27": True,
    "2026-10-01": True, "2026-10-02": True, "2026-10-03": True, "2026-10-04": True,
    "2026-10-05": True, "2026-10-06": True, "2026-10-07": True, "2026-10-10": False,
}

def _load_cn_holiday_map(year: int) -> dict:
    if year in _CN_HOLIDAY_MEM:
        return _CN_HOLIDAY_MEM[year]
    cache_fp = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), f"cn_holidays_{year}.json")
    data = None
    if os.path.isfile(cache_fp):
        try:
            with open(cache_fp, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = None
    if not data:
        import urllib.request as _ureq
        urls = [
            f"https://fastly.jsdelivr.net/gh/NateScarlet/holiday-cn@master/{year}.json",
            f"https://cdn.jsdelivr.net/gh/NateScarlet/holiday-cn@master/{year}.json",
            f"https://raw.githubusercontent.com/NateScarlet/holiday-cn/master/{year}.json",
        ]
        for u in urls:
            try:
                req = _ureq.Request(u, headers={"User-Agent": "ASSET-AssetManager/1.0"})
                with _ureq.urlopen(req, timeout=5) as resp:
                    if resp.status == 200:
                        raw = json.loads(resp.read().decode("utf-8"))
                        if isinstance(raw, dict) and isinstance(raw.get("days"), list):
                            data = raw
                            try:
                                with open(cache_fp, "w", encoding="utf-8") as wf:
                                    json.dump(raw, wf, ensure_ascii=False)
                            except Exception:
                                pass
                            break
            except Exception:
                continue
    mp = {}
    if isinstance(data, dict) and isinstance(data.get("days"), list):
        for item in data["days"]:
            dt_s = item.get("date")
            if dt_s:
                mp[dt_s] = bool(item.get("isOffDay"))
    elif year == 2026:
        mp = dict(_CN_HOLIDAY_BUILTIN_2026)
    _CN_HOLIDAY_MEM[year] = mp
    return mp

def _is_cn_workday(d: datetime.date) -> bool:
    """严格按中国国务院工作日规则：跳过普通周末与法定假日，调休补班日视为工作日。"""
    mp = _load_cn_holiday_map(d.year)
    ds = d.isoformat()
    if ds in mp:
        return not mp[ds]  # isOffDay=True 放假跳过；isOffDay=False 调休补班正常发信
    return d.weekday() < 5

def _calc_renewal(r: dict):
    d = dict(r)
    today = datetime.date.today()
    exp = (d.get("expire_date") or "").strip()
    rem = int(d.get("remind_days") or 30)
    if d.get("status") == "已停用":
        d["days_left"] = None; d["alert_level"] = "已停用"; return d
    try:
        ed = datetime.date.fromisoformat(exp)
        dl = (ed - today).days
        d["days_left"] = dl
        if dl < 0: d["alert_level"] = "已过期"
        elif dl <= rem: d["alert_level"] = "即将到期"
        else: d["alert_level"] = "正常"
    except Exception:
        d["days_left"] = None; d["alert_level"] = "未设日期"
    return d

def _send_smtp_html(cfg: dict, subject: str, html_body: str):
    host = (cfg.get("smtp_host") or "").strip()
    port = int(cfg.get("smtp_port") or 465)
    user = (cfg.get("smtp_user") or "").strip()
    pw = (cfg.get("smtp_pass") or "").strip()
    rcpts = [x.strip() for x in re.split(r"[,;\s]+", cfg.get("to_emails") or "") if "@" in x]
    if not host or not user or not pw or not rcpts:
        raise RuntimeError("请先完整填写 SMTP 服务器、发件账号、授权码和收件人邮箱")
    msg = MIMEText(html_body, "html", "utf-8")
    msg["From"] = user
    msg["To"] = ", ".join(rcpts)
    msg["Subject"] = Header(subject, "utf-8")
    if cfg.get("use_ssl", True):
        srv = smtplib.SMTP_SSL(host, port, timeout=12)
    else:
        srv = smtplib.SMTP(host, port, timeout=12)
        srv.starttls()
    try:
        srv.login(user, pw)
        srv.sendmail(user, rcpts, msg.as_string())
    finally:
        try: srv.quit()
        except Exception: pass
    return len(rcpts)

def _build_renewal_email_html(due_items):
    rows_html = "".join(
        f"<tr><td style='padding:8px;border:1px solid #ddd'><b>{x['title']}</b></td>"
        f"<td style='padding:8px;border:1px solid #ddd'>{x['category']}</td>"
        f"<td style='padding:8px;border:1px solid #ddd'>{x['vendor'] or '-'}</td>"
        f"<td style='padding:8px;border:1px solid #ddd'>{x['expire_date']}</td>"
        f"<td style='padding:8px;border:1px solid #ddd;color:{'#dc2626' if x['days_left']<0 else '#d97706'};font-weight:bold'>"
        f"{'已过期 ' + str(abs(x['days_left'])) + ' 天' if x['days_left']<0 else '剩余 ' + str(x['days_left']) + ' 天'}</td>"
        f"<td style='padding:8px;border:1px solid #ddd'>{('¥'+str(x['cost'])) if x.get('cost') else '-'}</td></tr>"
        for x in due_items
    )
    return (
        f"<div style='font-family:Microsoft YaHei,sans-serif;color:#111'>"
        f"<h3>⏰ ITAdmin 企业 IT 行政管理平台 · 维保与续费到期预警</h3>"
        f"<p>以下 <b>{len(due_items)}</b> 项专线/授权/维保已到期或即将到期，请及时跟进续费：</p>"
        f"<table style='border-collapse:collapse;width:100%;font-size:13px'>"
        f"<tr style='background:#f4f4f5'><th style='padding:8px;border:1px solid #ddd'>项目名称</th><th style='padding:8px;border:1px solid #ddd'>分类</th>"
        f"<th style='padding:8px;border:1px solid #ddd'>供应商</th><th style='padding:8px;border:1px solid #ddd'>到期日期</th>"
        f"<th style='padding:8px;border:1px solid #ddd'>剩余天数</th><th style='padding:8px;border:1px solid #ddd'>参考金额</th></tr>"
        f"{rows_html}</table>"
        f"<p style='color:#666;font-size:12px;margin-top:14px'>本邮件由绿联 NAS 本地 ITAdmin 企业 IT 行政管理平台自动发送。</p></div>"
    )

def _run_renewal_notify(force_all_due: bool = False):
    today_s = datetime.date.today().isoformat()
    with get_conn() as c:
        cfg_r = c.execute("SELECT * FROM mail_config WHERE id=1").fetchone()
        if not cfg_r: return {"sent": 0, "due_count": 0, "msg": "尚未配置发信邮箱"}
        cfg = dict(cfg_r)
        all_rows = [_calc_renewal(dict(r)) for r in c.execute("SELECT * FROM renewals WHERE status!='已停用' ORDER BY expire_date ASC").fetchall()]
    due = [x for x in all_rows if x["alert_level"] in ("已过期", "即将到期") and (force_all_due or x.get("last_notified_date") != today_s)]
    if not due:
        return {"sent": 0, "due_count": 0, "msg": "当前没有需要发送预警的到期/临期项目"}
    subj = f"【ITAdmin 续费预警】有 {len(due)} 项专线/授权/维保即将到期或已过期"
    rcpt_cnt = _send_smtp_html(cfg, subj, _build_renewal_email_html(due))
    with get_conn() as c:
        for x in due:
            c.execute("UPDATE renewals SET last_notified_date=? WHERE id=?", (today_s, x["id"]))
    return {"sent": rcpt_cnt, "due_count": len(due), "msg": f"已向 {rcpt_cnt} 个收件人发送 {len(due)} 项预警邮件"}

def _renewal_scheduler_loop():
    while True:
        try:
            with get_conn() as c:
                cfg_r = c.execute("SELECT * FROM mail_config WHERE id=1").fetchone()
            if cfg_r and cfg_r["enabled"]:
                now = datetime.datetime.now()
                wd_only = bool(cfg_r["workday_only"]) if "workday_only" in cfg_r.keys() else False
                if (not wd_only or _is_cn_workday(now.date())) and now.hour >= int(cfg_r["check_hour"] or 9):
                    _run_renewal_notify(force_all_due=False)
        except Exception:
            pass
        time.sleep(1800)

threading.Thread(target=_renewal_scheduler_loop, daemon=True).start()

@app.get("/api/renewals")
def list_renewals(q: str = "", category: str = "", level: str = "", user=Depends(require_user)):
    with get_conn() as c:
        rows = [_calc_renewal(dict(r)) for r in c.execute("SELECT * FROM renewals ORDER BY CASE WHEN status='已停用' THEN 1 ELSE 0 END, expire_date ASC, id DESC").fetchall()]
    summary = {
        "active": sum(1 for x in rows if x["status"] != "已停用"),
        "expired": sum(1 for x in rows if x["alert_level"] == "已过期"),
        "soon": sum(1 for x in rows if x["alert_level"] == "即将到期"),
        "total_cost": round(sum(float(x["cost"]) for x in rows if x["status"] != "已停用" and x.get("cost")), 2),
    }
    if q.strip():
        kw = q.strip().lower()
        rows = [x for x in rows if kw in (x["title"]+x["vendor"]+x["contact"]+x["notes"]).lower()]
    if category: rows = [x for x in rows if x["category"] == category]
    if level: rows = [x for x in rows if x["alert_level"] == level]
    return {"summary": summary, "items": rows}

@app.post("/api/renewals")
def add_renewal(p: RenewalIn, user=Depends(require_admin)):
    with get_conn() as c:
        c.execute("INSERT INTO renewals(title,category,vendor,contact,start_date,expire_date,remind_days,cost,cycle,status,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                  (p.title.strip(), p.category, p.vendor.strip(), p.contact.strip(), p.start_date.strip(), p.expire_date.strip(), max(1, p.remind_days), p.cost, p.cycle, p.status, p.notes.strip()))
    return {"ok": True}

@app.put("/api/renewals/{rid}")
def upd_renewal(rid: int, p: RenewalIn, user=Depends(require_admin)):
    with get_conn() as c:
        c.execute("UPDATE renewals SET title=?,category=?,vendor=?,contact=?,start_date=?,expire_date=?,remind_days=?,cost=?,cycle=?,status=?,notes=? WHERE id=?",
                  (p.title.strip(), p.category, p.vendor.strip(), p.contact.strip(), p.start_date.strip(), p.expire_date.strip(), max(1, p.remind_days), p.cost, p.cycle, p.status, p.notes.strip(), rid))
    return {"ok": True}

@app.post("/api/renewals/{rid}/extend")
def extend_renewal(rid: int, user=Depends(require_admin)):
    with get_conn() as c:
        r = c.execute("SELECT expire_date FROM renewals WHERE id=?", (rid,)).fetchone()
        if not r: raise HTTPException(404, "记录不存在")
        try:
            ed = datetime.date.fromisoformat(r["expire_date"])
            new_ed = ed.replace(year=ed.year + 1).isoformat()
        except Exception:
            new_ed = (datetime.date.today() + datetime.timedelta(days=365)).isoformat()
        c.execute("UPDATE renewals SET expire_date=?, status='生效中', last_notified_date='' WHERE id=?", (new_ed, rid))
    return {"ok": True, "expire_date": new_ed}

@app.delete("/api/renewals/{rid}")
def del_renewal(rid: int, user=Depends(require_admin)):
    with get_conn() as c: c.execute("DELETE FROM renewals WHERE id=?", (rid,))
    return {"ok": True}

@app.get("/api/mail/config")
def get_mail_cfg(user=Depends(require_admin)):
    with get_conn() as c:
        r = c.execute("SELECT * FROM mail_config WHERE id=1").fetchone()
    if r:
        d = dict(r); d["enabled"] = bool(d["enabled"]); d["use_ssl"] = bool(d["use_ssl"]); d["workday_only"] = bool(d.get("workday_only", 0)); return d
    return {"enabled": False, "smtp_host": "smtp.exmail.qq.com", "smtp_port": 465, "use_ssl": True, "smtp_user": "", "smtp_pass": "", "to_emails": "", "check_hour": 9, "workday_only": False}

@app.post("/api/mail/config")
def save_mail_cfg(p: MailCfgIn, user=Depends(require_admin)):
    with get_conn() as c:
        c.execute("""INSERT INTO mail_config(id,enabled,smtp_host,smtp_port,use_ssl,smtp_user,smtp_pass,to_emails,check_hour,workday_only)
                     VALUES(1,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,smtp_host=excluded.smtp_host,
                     smtp_port=excluded.smtp_port,use_ssl=excluded.use_ssl,smtp_user=excluded.smtp_user,smtp_pass=excluded.smtp_pass,
                     to_emails=excluded.to_emails,check_hour=excluded.check_hour,workday_only=excluded.workday_only""",
                  (1 if p.enabled else 0, p.smtp_host.strip(), p.smtp_port, 1 if p.use_ssl else 0, p.smtp_user.strip(), p.smtp_pass.strip(), p.to_emails.strip(), max(0, min(23, p.check_hour)), 1 if p.workday_only else 0))
    return {"ok": True}

@app.post("/api/mail/test")
def test_mail(p: MailCfgIn, user=Depends(require_admin)):
    try:
        cnt = _send_smtp_html(p.dict(), "【ITAdmin 测试邮件】维保续费预警发信配置成功",
                              "<p>您好！这是来自 <b>ITAdmin 企业 IT 行政管理平台</b> 的测试邮件。收到此邮件说明您的 SMTP 预警发信已配置成功！</p>")
        return {"ok": True, "msg": f"测试邮件已成功发送到 {cnt} 个收件人，请查收！"}
    except Exception as e:
        raise HTTPException(400, f"发送失败：{e}")

@app.post("/api/renewals/notify-now")
def notify_renewals_now(user=Depends(require_admin)):
    try:
        return {"ok": True, **_run_renewal_notify(force_all_due=True)}
    except Exception as e:
        raise HTTPException(400, f"发送失败：{e}")
NET_CACHE = {"health": None, "ap": None, "speed": None, "door": None}

@app.get("/api/dashboard/overview")
def dashboard_overview(user=Depends(require_user)):
    base = stats(user=user)
    with get_conn() as c:
        ren_rows = [_calc_renewal(dict(r)) for r in c.execute("SELECT * FROM renewals WHERE status!='已停用' ORDER BY expire_date ASC, id DESC").fetchall()]
        inv_tasks = [dict(r) for r in c.execute("SELECT * FROM inventory_tasks WHERE status!='已完成' ORDER BY id DESC LIMIT 3").fetchall()]
        for it in inv_tasks:
            st = c.execute("SELECT COUNT(*) tot, SUM(CASE WHEN check_status!='未盘点' THEN 1 ELSE 0 END) chk FROM inventory_items WHERE task_id=?", (it["id"],)).fetchone()
            it["total"] = st[0] or 0; it["checked"] = st[1] or 0
        recent_hist = [dict(r) for r in c.execute("SELECT h.*, a.name asset_name FROM asset_history h LEFT JOIN assets a ON a.id=h.asset_id ORDER BY h.id DESC LIMIT 6").fetchall()]
    ren_summary = {
        "active": len(ren_rows),
        "expired": sum(1 for x in ren_rows if x["alert_level"] == "已过期"),
        "soon": sum(1 for x in ren_rows if x["alert_level"] == "即将到期"),
        "upcoming": ren_rows[:5],
    }
    return {**base, "renewals": ren_summary, "active_inv": inv_tasks, "recent_history": recent_hist, "net_cache": NET_CACHE}
HTML = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ITAdmin 企业 IT 行政管理平台</title><style>
*{box-sizing:border-box}body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:#f1f5f9;color:#0f172a;font-size:14px}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#0f172a,#1e3a8a);padding:16px}
.login-card{background:#fff;border-radius:14px;padding:30px 28px;width:100%;max-width:380px;box-shadow:0 20px 50px rgba(0,0,0,.3)}
.app{display:none;min-height:100vh}.app.show{display:flex}
.side{width:215px;background:#0f172a;color:#cbd5e1;display:flex;flex-direction:column;flex-shrink:0}
.logo{padding:18px 16px;border-bottom:1px solid #1e293b;color:#fff;font-weight:700;font-size:15px}
.logo small{display:block;color:#94a3b8;font-weight:400;font-size:12px;margin-top:3px}
.nav{padding:10px 8px;display:flex;flex-direction:column;gap:4px;flex:1}
.nav button{background:none;border:none;color:#cbd5e1;text-align:left;padding:10px 12px;border-radius:8px;cursor:pointer;font-size:14px}
.nav button:hover{background:#1e293b;color:#fff}.nav button.act{background:#2563eb;color:#fff;font-weight:600}
.sfoot{padding:12px 14px;border-top:1px solid #1e293b;font-size:12px;display:flex;justify-content:space-between;align-items:center;color:#94a3b8}
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.top{background:#fff;border-bottom:1px solid #e2e8f0;padding:12px 20px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;position:sticky;top:0;z-index:20}
.body{padding:18px 20px;max-width:1520px;width:100%;margin:0 auto}.view{display:none}.view.act{display:block}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;margin-bottom:16px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:14px;margin-bottom:14px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px;margin-bottom:14px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
.kv{font-size:24px;font-weight:700;margin-top:6px}.muted{color:#64748b;font-size:12px}
.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
input,select,textarea{padding:7px 10px;border:1px solid #cbd5e1;border-radius:7px;font-size:13px;font-family:inherit}
input:focus,select:focus,textarea:focus{outline:none;border-color:#111111}
.btn{padding:7px 12px;border-radius:7px;border:1px solid #cbd5e1;background:#fff;cursor:pointer;font-size:13px;display:inline-flex;align-items:center;gap:4px}
.btn:hover{background:#f8fafc}.pri{background:#2563eb;color:#fff;border-color:#111111}.pri:hover{background:#1d4ed8}
.suc{background:#16a34a;color:#fff;border-color:#16a34a}.warn{background:#d97706;color:#fff;border-color:#52525b}
.dan{color:#dc2626;border-color:#fecaca;background:#fef2f2}.sm{padding:4px 8px;font-size:12px}
.twrap{overflow-x:auto;border:1px solid #e2e8f0;border-radius:8px}
table{width:100%;border-collapse:collapse;font-size:13px;background:#fff}
th,td{padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:left;white-space:nowrap}
th{background:#f8fafc;color:#475569;font-weight:600}tr:hover td{background:#f8fafc}
th.act-col,td.act-col{position:sticky;right:0;background:#fff;box-shadow:-4px 0 8px rgba(0,0,0,.05)}
th.act-col{background:#f8fafc}tr:hover td.act-col{background:#f1f5f9}
.badge{padding:2px 8px;border-radius:99px;font-size:12px;font-weight:600}
.b-use{background:#dcfce7;color:#111111}.b-idle{background:#dbeafe;color:#52525b}.b-rep{background:#fef3c7;color:#b45309}.b-ret{background:#fee2e2;color:#b91c1c}
.brow{display:grid;grid-template-columns:130px 1fr 90px;gap:8px;align-items:center;margin:8px 0;font-size:13px}
.btrk{height:10px;background:#e2e8f0;border-radius:99px;overflow:hidden}.bfil{height:100%;background:#2563eb;border-radius:99px}
.alert{background:#fffbeb;border:1px solid #fde68a;color:#92400e;padding:10px 14px;border-radius:8px;margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;gap:10px}
.modal{position:fixed;inset:0;background:rgba(15,23,42,.55);display:none;align-items:center;justify-content:center;padding:14px;z-index:100}
.modal.open{display:flex}.box{background:#fff;border-radius:12px;width:100%;max-width:780px;max-height:92vh;display:flex;flex-direction:column}
.mhdr{padding:14px 18px;border-bottom:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;font-weight:700;font-size:15px}
.mbdy{padding:16px 18px;overflow-y:auto}.mftr{padding:12px 18px;border-top:1px solid #e2e8f0;display:flex;justify-content:flex-end;gap:8px}
.fgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px}.fg{display:flex;flex-direction:column;gap:4px}.fg.full{grid-column:1/-1}
.fg label{font-size:12px;color:#475569;font-weight:600}.tl{border-left:3px solid #2563eb;padding:6px 12px;background:#f8fafc;margin-bottom:8px;border-radius:0 6px 6px 0}
.toast{position:fixed;bottom:20px;right:20px;background:#0f172a;color:#fff;padding:10px 16px;border-radius:8px;display:none;z-index:200}
.pbar{height:12px;background:#e2e8f0;border-radius:99px;overflow:hidden;margin:8px 0}.pfill{height:100%;background:#16a34a;transition:width .3s}
@media(max-width:860px){.app.show{flex-direction:column}.side{width:100%}.nav{flex-direction:row;overflow-x:auto}.fgrid{grid-template-columns:1fr}}
</style><style id="bw-theme">
body{background:#f4f4f5!important;color:#111111!important}
.login-wrap{background:linear-gradient(135deg,#09090b,#27272a)!important}
.login-card{border:1px solid #e4e4e7!important}
.side{background:#09090b!important;color:#a1a1aa!important;border-right:1px solid #27272a}
.logo{border-bottom-color:#27272a!important;color:#ffffff!important}
.nav button{color:#a1a1aa!important}
.nav button:hover{background:#18181b!important;color:#ffffff!important}
.nav button.act{background:#ffffff!important;color:#09090b!important;font-weight:700!important}
.sfoot{border-top-color:#27272a!important;color:#a1a1aa!important}
.top{background:#ffffff!important;border-bottom:1px solid #e4e4e7!important}
.card{background:#ffffff!important;border:1px solid #e4e4e7!important;box-shadow:0 1px 2px rgba(0,0,0,.03)!important}
input:focus,select:focus,textarea:focus{border-color:#111111!important}
.btn{border-color:#d4d4d8!important;color:#18181b!important;background:#ffffff!important}
.btn:hover{background:#f4f4f5!important;border-color:#a1a1aa!important}
.pri{background:#111111!important;color:#ffffff!important;border-color:#111111!important}
.pri:hover{background:#27272a!important;border-color:#27272a!important}
.suc{background:#27272a!important;color:#ffffff!important;border-color:#27272a!important}
.warn{background:#52525b!important;color:#ffffff!important;border-color:#52525b!important}
.dan{background:#ffffff!important;color:#18181b!important;border-color:#71717a!important}
.dan:hover{background:#18181b!important;color:#ffffff!important}
th{background:#fafafa!important;color:#52525b!important}
th.act-col{background:#fafafa!important}
tr:hover td,tr:hover td.act-col{background:#f4f4f5!important}
.b-use{background:#18181b!important;color:#ffffff!important}
.b-idle{background:#f4f4f5!important;color:#27272a!important;border:1px solid #d4d4d8}
.b-rep{background:#e4e4e7!important;color:#18181b!important}
.b-ret{background:#ffffff!important;color:#52525b!important;border:1px solid #71717a}
.bfil,.pfill{background:#18181b!important}
.tl{border-left-color:#18181b!important;background:#fafafa!important}
.alert{background:#fafafa!important;border:1px solid #d4d4d8!important;color:#18181b!important}
#batchBar{background:#f4f4f5!important;border:1px solid #d4d4d8}
</style><style id="mob-fix">
#mobMenuBtn{display:none}
#mobMask{display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:140;backdrop-filter:blur(2px)}
#mobMask.open{display:block}
@media(max-width:860px){
  html,body{max-width:100vw!important;overflow-x:hidden!important;font-size:14px!important}
  .app.show{flex-direction:column!important;width:100%!important;overflow-x:hidden!important}
  .main,.body,.view,.grid2,.card,.kpis,.kpis>*,.grid2>*{min-width:0!important;max-width:100%!important}
  .top{width:100%!important;padding:12px 14px!important;box-shadow:0 1px 4px rgba(0,0,0,.06)}
  #mobMenuBtn{display:inline-flex!important;align-items:center;gap:6px;padding:9px 14px!important;font-size:15px!important;font-weight:700!important;min-height:40px;border-radius:9px!important;background:#111111!important;color:#ffffff!important;border-color:#111111!important;flex-shrink:0}
  #vtitle{font-size:16px!important;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .side{position:fixed!important;top:0;left:0;bottom:0;width:260px!important;z-index:150;transform:translateX(-100%);transition:transform .22s ease;overflow-y:auto!important;height:100vh!important}
  .side.mob-open{transform:translateX(0)!important}
  .nav{flex-direction:column!important;overflow-x:visible!important}
  .nav button{padding:12px 14px!important;font-size:15px!important}
  .body{padding:12px 12px 28px!important}
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:10px!important;margin-bottom:12px!important}
  .grid2{grid-template-columns:minmax(0,1fr)!important;gap:12px!important;margin-bottom:12px!important}
  .card{padding:14px!important;border-radius:12px!important;margin-bottom:12px!important}
  .kv{font-size:20px!important}
  .alert{flex-direction:column!important;align-items:flex-start!important;gap:8px!important;font-size:13px!important;line-height:1.5}
  .alert .btn{align-self:flex-end;white-space:nowrap!important;padding:6px 12px!important}
  .twrap{width:100%!important;overflow-x:auto!important;-webkit-overflow-scrolling:touch}
  th,td{padding:8px 9px!important;font-size:13px!important}
  .btn{min-height:34px;white-space:nowrap!important}
  input,select,textarea{font-size:16px!important}
  .fgrid{grid-template-columns:1fr!important}
  .brow{grid-template-columns:92px 1fr 64px!important;font-size:12px!important}
  th.act-col,td.act-col{position:static!important;box-shadow:none!important}
  #hcApList .badge{font-size:11px!important;padding:3px 7px!important}
}
</style>
<!--ITAdmin_FAVICON_START--><link rel="icon" type="image/png" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PHJlY3Qgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0IiByeD0iMTQiIGZpbGw9IiMxMTE4MjciLz48cGF0aCBkPSJNMjAgMThoMjR2NkgyNnY2aDE0djZIMjZ2NmgxOHY2SDIwVjE4eiIgZmlsbD0iI2ZmZmZmZiIvPjwvc3ZnPg=="><link rel="apple-touch-icon" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PHJlY3Qgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0IiByeD0iMTQiIGZpbGw9IiMxMTE4MjciLz48cGF0aCBkPSJNMjAgMThoMjR2NkgyNnY2aDE0djZIMjZ2NmgxOHY2SDIwVjE4eiIgZmlsbD0iI2ZmZmZmZiIvPjwvc3ZnPg=="><!--ITAdmin_FAVICON_END-->
</head><body>

<div class="login-wrap" id="loginScreen">
  <div class="login-card">
    <img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxODUgNDAiIHdpZHRoPSIxODUiIGhlaWdodD0iNDAiPjxyZWN0IHg9IjMiIHk9IjUiIHdpZHRoPSIzMCIgaGVpZ2h0PSIzMCIgcng9IjgiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzExMTgyNyIgc3Ryb2tlLXdpZHRoPSIyLjQiLz48cGF0aCBkPSJNMTIgMTNoMTJNMTIgMjBoOU0xMiAyN2gxMiIgc3Ryb2tlPSIjMTExODI3IiBzdHJva2Utd2lkdGg9IjIuNCIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+PGNpcmNsZSBjeD0iMjQiIGN5PSIyMCIgcj0iMiIgZmlsbD0iIzExMTgyNyIvPjx0ZXh0IHg9IjQyIiB5PSIyNiIgZm9udC1mYW1pbHk9InN5c3RlbS11aSwtYXBwbGUtc3lzdGVtLHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMTYiIGZvbnQtd2VpZ2h0PSI4MDAiIGZpbGw9IiMxMTE4MjciPklUQWRtaW4gSHViPC90ZXh0Pjwvc3ZnPg==" alt="ITAdmin Hub" style="height:44px;display:block;margin:0 0 14px"><h2 style="margin:0 0 6px;font-size:19px">ITAdmin 企业 IT 行政管理平台</h2>
    <p class="muted" style="margin:0 0 20px">Designed by UniverseTianYu</p>
    <div class="fg" style="margin-bottom:12px"><label>管理员账号</label><input id="lu" placeholder="请输入账号"></div>
    <div class="fg" style="margin-bottom:18px"><label>登录密码</label><input id="lp" type="password" placeholder="请输入密码" onkeydown="if(event.key==='Enter')doLogin()"></div>
    <button class="btn pri" style="width:100%;justify-content:center;padding:10px" onclick="doLogin()">登 录 系 统</button>
    <p id="lerr" style="color:#dc2626;font-size:12px;margin-top:10px;min-height:16px"></p>
  </div>
</div>

<div class="app" id="appShell">
<aside class="side">
  <div class="logo"><img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxODUgNDAiIHdpZHRoPSIxODUiIGhlaWdodD0iNDAiPjxyZWN0IHg9IjMiIHk9IjUiIHdpZHRoPSIzMCIgaGVpZ2h0PSIzMCIgcng9IjgiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzExMTgyNyIgc3Ryb2tlLXdpZHRoPSIyLjQiLz48cGF0aCBkPSJNMTIgMTNoMTJNMTIgMjBoOU0xMiAyN2gxMiIgc3Ryb2tlPSIjMTExODI3IiBzdHJva2Utd2lkdGg9IjIuNCIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+PGNpcmNsZSBjeD0iMjQiIGN5PSIyMCIgcj0iMiIgZmlsbD0iIzExMTgyNyIvPjx0ZXh0IHg9IjQyIiB5PSIyNiIgZm9udC1mYW1pbHk9InN5c3RlbS11aSwtYXBwbGUtc3lzdGVtLHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMTYiIGZvbnQtd2VpZ2h0PSI4MDAiIGZpbGw9IiMxMTE4MjciPklUQWRtaW4gSHViPC90ZXh0Pjwvc3ZnPg==" alt="ITAdmin Hub" style="height:34px;display:block;margin-bottom:8px;filter:brightness(0) invert(1)">ITAdmin 企业 IT 行政管理平台<small>Designed by UniverseTianYu</small></div>
    <div class="nav">
    <button class="act" data-v="dash" data-mod="dash">📊 总览仪表盘</button>
    <div style="height:1px;background:#27272a;margin:6px 8px"></div>
    <div id="assetNavHdr" data-mod-group="asset" onclick="if(!curUserMods.includes('asset'))return;const g=document.getElementById('assetSubNav'),a=document.getElementById('assetArr');const o=g.style.display!=='none';g.style.display=o?'none':'flex';a.textContent=o?'▸':'▾';" style="display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-radius:8px;cursor:pointer;color:#ffffff;font-weight:600;font-size:14px;user-select:none" onmouseover="this.style.background='#18181b'" onmouseout="this.style.background='none'">
      <span data-mod-hdr="asset">📦 资产管理</span><span id="assetArr" style="color:#a1a1aa;font-size:12px">▾</span>
    </div>
    <div id="assetSubNav" data-mod="asset" style="display:flex;flex-direction:column;gap:3px;padding-left:14px;margin-left:14px;border-left:1px solid #27272a">
      <button data-v="it" style="padding:8px 10px;font-size:13px">💻 IT 资产管理</button>
      <button data-v="admin" style="padding:8px 10px;font-size:13px">🏢 行政资产管理</button>
      <button data-v="dep" style="padding:8px 10px;font-size:13px">📉 折旧计算报表</button>
      <button data-v="inv" style="padding:8px 10px;font-size:13px">✅ 资产盘点管理</button>
      <button data-v="hist" style="padding:8px 10px;font-size:13px">🔄 流转变更记录</button>
      <!--ITAdmin_V10_CON_NAV_START--><button data-v="consumables" style="padding:8px 10px;font-size:13px">🧴 耗材库存管理</button><!--ITAdmin_V10_CON_NAV_END-->
      <button data-v="roster" style="padding:8px 10px;font-size:13px">📋 特殊/自备名单</button>
      <!--ITAdmin_V8_NAV_START--><button data-v="handover" style="padding:8px 10px;font-size:13px">📝 入离职交接单</button>
      <button data-v="audit" style="padding:8px 10px;font-size:13px">🛡️ 备份与操作日志</button><!--ITAdmin_V8_NAV_END-->
    </div>
    <div style="height:1px;background:#27272a;margin:6px 8px"></div>
        <div id="netNavHdr" data-mod-group="net" onclick="if(!curUserMods.includes('net'))return;const g=document.getElementById('netSubNav'),a=document.getElementById('netArr');const o=g.style.display!=='none';g.style.display=o?'none':'flex';a.textContent=o?'▸':'▾';" style="display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-radius:8px;cursor:pointer;color:#ffffff;font-weight:600;font-size:14px;user-select:none" onmouseover="this.style.background='#18181b'" onmouseout="this.style.background='none'">
      <span data-mod-hdr="net">🌐 IT网络运维</span><span id="netArr" style="color:#a1a1aa;font-size:12px">▾</span>
    </div>
    <div id="netSubNav" data-mod="net" style="display:flex;flex-direction:column;gap:3px;padding-left:14px;margin-left:14px;border-left:1px solid #27272a">
      <button data-v="net_viz" style="padding:8px 10px;font-size:13px">🛰️ 可视化巡检大屏</button>
      <button data-v="net_check" style="padding:8px 10px;font-size:13px">🩺 一键巡检与测速</button>
      <button data-v="net_fw" style="padding:8px 10px;font-size:13px">🛡️ 防火墙与外网</button>
      <button data-v="net_ap" style="padding:8px 10px;font-size:13px">📡 AP与无线管理</button>
      <button data-v="net_sw" style="padding:8px 10px;font-size:13px">🔀 核心与接入交换机</button>
      <button data-v="net_vlan" style="padding:8px 10px;font-size:13px">🗺️ VLAN与子网规划</button>
    </div>
    <div style="height:1px;background:#27272a;margin:6px 8px"></div>
    <button data-v="renewals" data-mod="renewals">⏰ 维保与续费预警</button>
    <div style="height:1px;background:#27272a;margin:6px 8px"></div>
    <button data-v="door" data-mod="door">🔑 门禁管理</button>
    <div style="height:1px;background:#27272a;margin:6px 8px"></div>
    <!--ITAdmin_GUIDE_NAV_START--><button data-v="guide" data-mod="guide">📖 IT行政指南</button>
    <div style="height:1px;background:rgba(255,255,255,0.08);margin:8px 4px;" data-mod="guide"></div><!--ITAdmin_GUIDE_NAV_END-->
    <button data-v="settings" data-mod="settings">⚙️ 账号与系统设置</button>
  </div>
  <div class="sfoot"><span id="curUserLbl">admin</span><button class="btn sm" style="background:#1e293b;color:#cbd5e1;border-color:#334155" onclick="doLogout()">退出</button></div>
</aside>

<main class="main">
<header class="top">
  <div style="display:flex;align-items:center;gap:10px"><button id="mobMenuBtn" class="btn sm" onclick="toggleMobMenu()">☰ 菜单</button><b id="vtitle" style="font-size:17px">总览仪表盘</b></div>
  <div id="assetTopBtns" style="display:none;gap:8px;flex-wrap:wrap">
    <label class="btn">📥 导入Excel<input type="file" accept=".xlsx" style="display:none" onchange="impXlsx(this)"></label>
    <button class="btn" onclick="location='/api/export'">⬇ 导出资产台账</button>
    <button class="btn" onclick="location='/api/backup'">💾 备份DB</button>
    <button class="btn pri" onclick="openAdd()">+ 新增资产</button>
  </div>
</header>

<div class="body">
<!--ITAdmin_V10_CON_VIEW_START-->
<section id="v-consumables" class="view">
  <div class="v8-wrap">
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:16px;" id="conKpis"></div>

    <div class="v8-card">
      <div class="v8-hd">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <div class="v8-mode-tabs" id="conDomTabs">
            <button type="button" class="v8-tab act" data-dom="IT耗材">💻 IT 耗材</button>
            <button type="button" class="v8-tab" data-dom="行政耗材">📎 行政耗材</button>
            <button type="button" class="v8-tab" data-dom="">全部耗材</button>
          </div>
          <div class="v8-mode-tabs" id="conSubTabs">
            <button type="button" class="v8-tab act" data-sub="stock">库存台账</button>
            <button type="button" class="v8-tab" data-sub="logs">出入库流水</button>
          </div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="v8-btn pri" id="conAddBtn">+ 新增耗材</button>
          <button type="button" class="v8-btn" id="conExpBtn">↓ 导出耗材 Excel</button>
        </div>
      </div>

      <div class="v8-toolbar">
        <input id="conKw" class="v8-inp" placeholder="搜索名称、分类、规格、存放位置或领用人..." style="max-width:300px;">
        <label id="conLowWrap" style="display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer;"><input type="checkbox" id="conLowChk"> 仅看低库存预警</label>
        <button type="button" class="v8-btn" id="conSearchBtn">查询</button>
      </div>

      <div id="conStockPane" class="v8-tbl-wrap">
        <table class="v8-tbl">
          <thead><tr><th>类型</th><th>耗材名称</th><th>分类</th><th>规格型号</th><th>当前库存</th><th>预警线</th><th>单价</th><th>存放位置</th><th>状态</th><th style="width:215px;">操作</th></tr></thead>
          <tbody id="conTb"><tr><td colspan="10" class="v8-empty">加载中...</td></tr></tbody>
        </table>
      </div>

      <div id="conLogPane" class="v8-tbl-wrap" style="display:none;">
        <table class="v8-tbl">
          <thead><tr><th style="width:155px;">时间</th><th>类型</th><th>耗材名称</th><th>操作</th><th>变动</th><th>库存变化</th><th>领用/经手人</th><th>部门</th><th>备注</th></tr></thead>
          <tbody id="conLogTb"><tr><td colspan="9" class="v8-empty">加载中...</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>
</section>
<!--ITAdmin_V10_CON_VIEW_END-->
<!--ITAdmin_V8_VIEW_START-->
<section id="v-handover" class="view">
  <div class="v8-wrap">
    <div class="v8-card">
      <div class="v8-hd">
        <div>
          <h3>📝 员工入离职资产交接单</h3>
          <div class="v8-sub">按员工姓名自动汇总名下全部 IT 与行政资产，一键生成带公司 Logo 的标准 A4 打印签字单</div>
        </div>
        <div class="v8-mode-tabs">
          <button type="button" class="v8-tab act" id="hoModeOut" data-mode="offboard">资产交接单</button>
          <button type="button" class="v8-tab" id="hoModeIn" data-mode="onboard">资产领用单</button>
        </div>
      </div>
      <div class="v8-toolbar">
        <input id="hoSearch" class="v8-inp" placeholder="输入员工姓名筛选（支持拼音/关键字）..." style="max-width:260px;">
        <select id="hoSelect" class="v8-inp" style="max-width:300px;"><option value="">-- 请选择名下有资产的员工 --</option></select>
        <input id="hoDate" type="date" class="v8-inp" style="max-width:170px;">
        <button type="button" class="v8-btn pri" id="hoPrintBtn">🖨️ 生成并打印交接单</button>
      </div>
      <div id="hoSummary" class="v8-summary" style="display:none;"></div>
      <div id="hoTableBox" class="v8-tbl-wrap">
        <div class="v8-empty">请先在上方搜索或选择一名员工，系统将自动汇总其名下全部设备</div>
      </div>
      <div id="hoRosterBox" style="display:none;margin-top:14px;"></div>
      <div id="hoCheckBox" style="display:none;margin-top:16px;">
        <div style="font-size:13.5px;font-weight:700;color:#111;margin-bottom:8px;">IT 与行政交接核对清单（打印时自动带入签字单）</div>
        <div id="hoChecks" class="v8-checks"></div>
        <div style="margin-top:10px;">
          <input id="hoRemark" class="v8-inp" placeholder="补充交接备注（选填，例如：电源适配器已收回 / 门禁人脸已注销）">
        </div>
      </div>
    </div>
  </div>
</section>

<section id="v-audit" class="view">
  <div class="v8-wrap">
    <div class="v8-card" style="margin-bottom:16px;">
      <div class="v8-hd">
        <div>
          <h3>💾 自动备份中心（DB 每日覆盖 · 资产 Excel 每周覆盖）</h3>
          <div class="v8-sub">每天 03:00 自动备份数据库并覆盖原文件；每周一 03:00 自动导出 IT资产 & 行政资产 Excel 并覆盖原文件</div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="v8-btn pri" id="bkNowBtn">+ 立即备份 DB</button><button type="button" class="v8-btn" id="bkXlsBtn">📊 立即覆盖备份资产 Excel</button><button type="button" class="v8-btn" id="bkMkbBtn">🤖 同步资产到 AI 知识库</button>
          <button type="button" class="v8-btn" id="bkRefBtn">刷新列表</button>
        </div>
      </div>
      <div id="bkStatus" style="font-size:12.5px;color:#4b5563;margin-bottom:10px;"></div>
      <div class="v8-tbl-wrap">
        <table class="v8-tbl">
          <thead><tr><th>备份文件名</th><th>类型</th><th>大小</th><th>备份时间</th><th style="width:140px;">操作</th></tr></thead>
          <tbody id="bkTb"><tr><td colspan="5" class="v8-empty">加载中...</td></tr></tbody>
        </table>
      </div>
    </div>

    <div class="v8-card">
      <div class="v8-hd">
        <div>
          <h3>🛡️ 系统操作审计日志</h3>
          <div class="v8-sub">自动记录资产变更、查看/复制网络密码、指南编辑、维保与账号权限变动等关键操作</div>
        </div>
        <button type="button" class="v8-btn" id="auRefBtn">刷新日志</button>
      </div>
      <div class="v8-toolbar">
        <select id="auMod" class="v8-inp" style="max-width:170px;">
          <option value="">全部模块</option>
          <option value="资产管理">资产管理</option>
          <option value="网络运维">网络运维</option>
          <option value="IT行政指南">IT行政指南</option>
          <option value="入离职交接">入离职交接</option>
          <option value="维保预警">维保预警</option>
          <option value="账号权限">账号权限</option>
          <option value="数据备份">数据备份</option>
        </select>
        <input id="auKw" class="v8-inp" placeholder="搜索操作人、动作或详情..." style="max-width:280px;">
        <button type="button" class="v8-btn pri" id="auSearchBtn">查询</button>
      </div>
      <div class="v8-tbl-wrap">
        <table class="v8-tbl">
          <thead><tr><th style="width:155px;">时间</th><th style="width:110px;">操作人</th><th style="width:100px;">模块</th><th style="width:150px;">操作动作</th><th>详情</th><th style="width:115px;">来源 IP</th></tr></thead>
          <tbody id="auTb"><tr><td colspan="6" class="v8-empty">加载中...</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>
</section>
<!--ITAdmin_V8_VIEW_END-->
<!--ITAdmin_GUIDE_VIEW_START-->
<section id="v-guide" class="view">
  <div id="ga-view">
    <div class="ga-top">
      <div>
        <h2>📖 IT行政指南管理</h2>
        <div style="font-size:12.5px;color:#6b7280;margin-top:3px;">编辑内容后实时同步到未登录首页「办公大楼入驻指南 · IT行政指南」</div>
      </div>
      <div class="ga-actions">
        <button type="button" class="ga-btn pri" id="ga-add-btn">+ 新增指南板块</button>
        <button type="button" class="ga-btn" id="ga-pdf-btn">📄 从 PDF 一键导入配图</button>
        <input type="file" id="ga-pdf-input" accept=".pdf,application/pdf" style="display:none;">
        <button type="button" class="ga-btn" id="ga-reset-btn">🔄 恢复默认指南</button>
      </div>
    </div>
    <div id="ga-list" class="ga-list"></div>
  </div>
</section>
<!--ITAdmin_GUIDE_VIEW_END-->
<section id="v-dash" class="view act">
  <div class="kpis" id="kpis"></div><div id="alerts"></div>
  <div class="grid2" id="dashOpsGrid">
    <div class="card" id="dashRenCard">
      <div class="bar" style="justify-content:space-between;margin-bottom:8px"><b>⏰ 即将到期维保 / 续费 Top 5</b><button class="btn sm" onclick="go('renewals')">全部</button></div>
      <div class="twrap"><table><thead><tr><th>状态</th><th>项目名称</th><th>到期日</th><th>剩余</th></tr></thead><tbody id="dashRenTb"></tbody></table></div>
    </div>
    <div class="card" id="dashHistCard">
      <div class="bar" style="justify-content:space-between;margin-bottom:8px"><b>🔄 最近资产流转动态 Top 6</b><button class="btn sm" onclick="go('hist')">全部</button></div>
      <div class="twrap"><table><thead><tr><th>日期</th><th>资产编号</th><th>操作</th><th>使用人 / 备注</th></tr></thead><tbody id="dashHistTb"></tbody></table></div>
    </div>
  </div>
  <div class="grid2">
    <div class="card"><b>按资产分类分布（台数）</b><div id="catBars" style="margin-top:10px"></div></div>
    <div class="card"><b>按使用部门分布（条目 Top 12）</b><div id="deptBars" style="margin-top:10px"></div></div>
  </div>
</section>

<section id="v-assets" class="view">
  <div class="card" style="padding:12px 14px">
    <div class="bar">
      <input id="q" placeholder="搜索编号、使用人、型号、序列号、品牌、楼层、备注..." style="flex:1;min-width:210px" oninput="loadAssets()">
      <select id="fcat" onchange="loadAssets()"><option value="">全部分类</option></select>
      <select id="fst" onchange="loadAssets()"><option value="">全部状态</option><option>使用中</option><option>闲置</option><option>维修中</option><option>已报废</option></select>
      <select id="fdept" onchange="loadAssets()"><option value="">全部部门</option></select>
      <select id="fent" onchange="loadAssets()"><option value="">全部主体</option></select>
      <select id="fsort" onchange="loadAssets()" title="列表排序方式">
        <option value="default">默认排序（最新）</option>
        <option value="code_asc">资产编号：从小到大 ↑</option>
        <option value="code_desc">资产编号：从大到小 ↓</option>
        <option value="date_desc">按日期：从新到旧 ↓</option>
        <option value="date_asc">按日期：从旧到新 ↑</option>
      </select>
      <button class="btn" onclick="resetF()">重置</button>
      <button class="btn" onclick="dlAssetTemplate()">📄 导出模板</button>
      <button class="btn dan" onclick="openDelByTime()">🗑 按时间批量删除</button>
      <button class="btn pri" onclick="openAdd(curDomain)">+ 新增<span id="addDomLbl">IT资产</span></button>
    </div>
    <div id="batchBar" class="bar" style="display:none;background:#eff6ff;padding:8px 12px;border-radius:8px">
      <b id="selCnt">已选 0 条</b>
      <select id="b_dom"><option value="">调整模块...</option><option>IT资产</option><option>行政资产</option></select>
      <select id="b_st"><option value="">改状态...</option><option>使用中</option><option>闲置</option><option>维修中</option><option>已报废</option></select>
      <input id="b_dept" placeholder="改部门" style="width:120px">
      <input id="b_yr" type="number" min="1" placeholder="折旧年限" style="width:95px">
      <button class="btn pri sm" onclick="applyBatch(false)">应用批量修改</button>
      <button class="btn sm" onclick="printBatchLabels()">🏷 批量打印标签</button>
      <button class="btn sm" onclick="exportXiaobiao()">📤 导出小标数据源</button>
      <button class="btn dan sm" onclick="applyBatch(true)">批量删除</button>
    </div>
    <div class="muted" style="margin-bottom:8px">💡 双击任意一行或点右侧「编辑」即可修改全部字段（含 IT/行政模块归属、折旧年限与残值率）。 <span id="acnt" style="float:right"></span></div>
    <div class="twrap"><table><thead><tr>
      <th><input type="checkbox" id="chkAll" onchange="toggleAll(this)"></th>
      <th>状态</th><th id="thAssetCode" onclick="toggleCodeSort()" style="cursor:pointer;user-select:none" title="点击按资产编号从小到大 / 从大到小排序">资产编号 <span id="codeSortIcon" style="font-size:11px;opacity:.6">⇅</span></th><th>分类</th><th>品牌 / 名称</th><th>型号</th><th>序列号</th><th>数量</th><th>原值(元)</th><th>当前净值</th><th>当前使用人</th><th>部门 / 位置</th>
      <th class="act-col">操作（固定）</th>
    </tr></thead><tbody id="atb"></tbody></table></div>
  </div>
</section>

<section id="v-dep" class="view">
  <div class="kpis" id="depKpis"></div>
  <div class="card">
    <div class="bar">
      <select id="dep_dom" onchange="loadDep()"><option value="">全部模块</option><option>IT资产</option><option>行政资产</option></select>
      <input id="dep_q" placeholder="搜索编号、名称、使用人、部门..." style="flex:1;min-width:200px" oninput="loadDep()">
      <label class="muted">核算基准日：</label><input id="dep_date" type="date" onchange="loadDep()">
      <button class="btn pri" onclick="exportDep()">⬇ 导出折旧明细表 (.xlsx)</button>
    </div>
    <div class="muted" style="margin-bottom:8px">折旧方法：年限平均法（直线法）· 月折旧额 = 原值 × (1 - 残值率) ÷ (折旧年限 × 12)。点击「调参数」可修改单台设备的年限或残值率。</div>
    <div class="twrap"><table><thead><tr>
      <th>模块</th><th>资产编号</th><th>分类</th><th>设备名称</th><th>启用日期</th><th>原值(元)</th><th>年限/残值率</th><th>已用/总月</th><th>月折旧</th><th>累计折旧</th><th>当前净值</th><th>状态</th><th class="act-col">操作</th>
    </tr></thead><tbody id="deptb"></tbody></table></div>
  </div>
</section>

<section id="v-inv" class="view">
  <div class="card" id="invListCard">
    <div class="bar">
      <b>盘点任务列表</b>
      <button class="btn pri" style="margin-left:auto" onclick="openInvModal()">+ 发起新盘点任务</button>
    </div>
    <div class="twrap"><table><thead><tr>
      <th>任务名称</th><th>盘点范围</th><th>状态</th><th>进度（已盘/总数）</th><th>正常 / 盘亏 / 异常</th><th>创建时间</th><th class="act-col">操作</th>
    </tr></thead><tbody id="invTasksTb"></tbody></table></div>
  </div>

  <div class="card" id="invDetailCard" style="display:none">
    <div class="bar">
      <button class="btn sm" onclick="backInvList()">← 返回任务列表</button>
      <b id="invTitle" style="font-size:15px"></b>
      <span id="invProgTxt" class="muted"></span>
      <button class="btn sm" style="margin-left:auto" onclick="exportInv()">⬇ 导出盘点报告</button>
      <button class="btn sm suc" id="btnFinishInv" onclick="finishInv()">✓ 结束并归档盘点</button>
    </div>
    <div class="pbar"><div class="pfill" id="invPfill" style="width:0%"></div></div>
    <div class="bar" style="margin-top:12px;background:#f8fafc;padding:10px;border-radius:8px">
      <input id="scanInput" placeholder="🔫 扫码枪扫描或输入「资产编号 / 序列号」按回车快速核销..." style="flex:1;min-width:260px" onkeydown="if(event.key==='Enter')doScan()">
      <button class="btn pri" onclick="doScan()">快速核销为正常</button>
      <select id="invFilterSt" onchange="loadInvItems()"><option value="">全部状态</option><option>未盘点</option><option>在库正常</option><option>盘亏</option><option>信息不符</option><option>已损坏</option></select>
      <input id="invQ" placeholder="筛选列表..." style="width:160px" oninput="loadInvItems()">
    </div>
    <div class="twrap"><table><thead><tr>
      <th>盘点状态</th><th>模块</th><th>资产编号</th><th>设备名称 / 型号</th><th>序列号</th><th>账面使用人 / 部门</th><th>位置</th><th>盘点备注</th><th class="act-col">快速盘点</th>
    </tr></thead><tbody id="invItemsTb"></tbody></table></div>
  </div>
</section>

<section id="v-hist" class="view"><div class="card">
  <div class="bar"><input id="hq" placeholder="搜索编号、姓名、设备名称或备注..." style="flex:1" oninput="loadHist()"></div>
  <div class="twrap"><table><thead><tr><th>日期</th><th>资产编号</th><th>设备名称</th><th>操作类型</th><th>原使用人</th><th>现使用人 / 部门</th><th>操作人</th><th>备注</th></tr></thead><tbody id="htb"></tbody></table></div>
</div></section>

<section id="v-roster" class="view"><div class="card">
  <div class="bar">
    <select id="rtype" onchange="loadRoster()"><option value="">全部名单类别</option><option>特殊情况/报销设备</option><option>公司设备名单</option><option>自备电脑名单</option></select>
    <input id="rq" placeholder="搜索姓名、设备或序列号..." style="flex:1" oninput="loadRoster()">
    <button class="btn" onclick="dlRosterTemplate()">📄 导出模板</button>
    <label class="btn">📥 导入名单<input type="file" accept=".xlsx" style="display:none" onchange="impRosterXlsx(this)"></label>
    <button class="btn pri" onclick="openRoster()">+ 新增名单记录</button>
  </div>
  <div class="twrap"><table><thead><tr><th>类别</th><th>姓名</th><th>设备/情况说明</th><th>型号明细</th><th>序列号</th><th>备注</th><th class="act-col">操作</th></tr></thead><tbody id="rtb"></tbody></table></div>
</div></section>

<!-- IT网络运维：全息可视化巡检大屏 -->
<section id="v-net_viz" class="view">
<style id="nv-css">
.nv-stage{position:relative;border-radius:16px;overflow:hidden;background:radial-gradient(ellipse at 18% 12%,#1d2230 0%,#0d0e12 52%,#070709 100%);color:#f3f4f6;padding:18px;border:1px solid rgba(255,255,255,.12);box-shadow:0 20px 50px rgba(0,0,0,.45);min-height:760px}
.nv-stage::before,.nv-stage::after{content:"";position:absolute;border-radius:50%;filter:blur(70px);pointer-events:none;z-index:0}
.nv-stage::before{width:340px;height:340px;top:-110px;left:-90px;background:rgba(255,255,255,.07);animation:nvOrbA 15s ease-in-out infinite alternate}
.nv-stage::after{width:300px;height:300px;bottom:-60px;right:-80px;background:rgba(148,163,184,.10);animation:nvOrbB 18s ease-in-out infinite alternate}
@keyframes nvOrbA{0%{transform:translate(0,0) scale(1)}100%{transform:translate(65px,110px) scale(1.18)}}
@keyframes nvOrbB{0%{transform:translate(0,0) scale(1)}100%{transform:translate(-55px,-95px) scale(1.2)}}
.nv-stage:fullscreen{border-radius:0;padding:22px;overflow-y:auto}
.nv-grid-bg{position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.03) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.03) 1px,transparent 1px);background-size:36px 36px;pointer-events:none;z-index:0}
#nvCanvas{position:absolute;inset:0;width:100%;height:100%;pointer-events:none;z-index:1}
.nv-scanline{position:absolute;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.85),#ffffff,rgba(255,255,255,.85),transparent);box-shadow:0 0 16px 3px rgba(255,255,255,.38);top:-10px;opacity:0;pointer-events:none;z-index:20}
.nv-scanline.scanning{opacity:1;animation:nvSweep 2.1s linear infinite}
@keyframes nvSweep{0%{top:0%}100%{top:100%}}
.nv-content{position:relative;z-index:2}
.nv-hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding-bottom:14px;margin-bottom:16px;border-bottom:1px solid rgba(255,255,255,.1)}
.nv-title-wrap{display:flex;align-items:center;gap:12px}
.nv-pulse-dot{width:10px;height:10px;border-radius:50%;background:#ffffff;box-shadow:0 0 0 0 rgba(255,255,255,.65);animation:nvPulse 2s infinite}
@keyframes nvPulse{0%{box-shadow:0 0 0 0 rgba(255,255,255,.65)}70%{box-shadow:0 0 0 11px rgba(255,255,255,0)}100%{box-shadow:0 0 0 0 rgba(255,255,255,0)}}
.nv-title{font-size:19px;font-weight:800;letter-spacing:.6px;background:linear-gradient(90deg,#ffffff,#d1d5db,#ffffff);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.nv-sub{font-size:12px;color:#9ca3af;margin-top:2px;font-family:ui-monospace,Consolas,monospace}
.nv-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.nv-btn{appearance:none;border:1px solid rgba(255,255,255,.22);background:rgba(255,255,255,.06);color:#f3f4f6;padding:7px 14px;border-radius:9px;font-size:13px;font-weight:600;cursor:pointer;backdrop-filter:blur(8px);transition:all .2s;display:inline-flex;align-items:center;gap:6px}
.nv-btn:hover{background:rgba(255,255,255,.14);border-color:rgba(255,255,255,.45);transform:translateY(-1px)}
.nv-btn.pri{background:#ffffff;border-color:#ffffff;color:#0d0e12;box-shadow:0 0 18px rgba(255,255,255,.2)}
.nv-btn.pri:hover{background:#e5e7eb;border-color:#e5e7eb}
.nv-btn:disabled{opacity:.55;cursor:not-allowed;transform:none}
.nv-kpis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:16px}
.nv-kpi{position:relative;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.11);border-radius:13px;padding:14px 16px;backdrop-filter:blur(12px);overflow:hidden;transition:border-color .2s,box-shadow .2s,background .2s}
.nv-kpi:hover{border-color:rgba(255,255,255,.28);background:rgba(255,255,255,.07);box-shadow:0 8px 24px rgba(0,0,0,.28)}
.nv-kpi::before{content:"";position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.35),transparent)}
.nv-kpi-lbl{font-size:12px;color:#9ca3af;display:flex;justify-content:space-between;align-items:center;font-weight:600}
.nv-kpi-val{font-size:24px;font-weight:800;color:#ffffff;margin:6px 0 4px;font-variant-numeric:tabular-nums}
.nv-kpi-sub{font-size:11.5px;color:#9ca3af;line-height:1.45}
.nv-gauge-wrap{display:flex;align-items:center;gap:14px}
.nv-ring{width:64px;height:64px;flex-shrink:0}
.nv-radar-arm{transform-origin:32px 32px;animation:nvSpin 3.6s linear infinite}
@keyframes nvSpin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}
.nv-main{display:grid;grid-template-columns:245px 1fr;gap:14px;align-items:start}
.nv-backbone{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.11);border-radius:14px;padding:14px;backdrop-filter:blur(12px)}
.nv-bb-title{font-size:13px;font-weight:700;color:#f3f4f6;margin-bottom:10px;display:flex;align-items:center;justify-content:space-between}
.nv-node{position:relative;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.12);border-radius:10px;padding:9px 11px;margin-bottom:10px;transition:all .2s}
.nv-node.on{border-color:rgba(255,255,255,.24);box-shadow:inset 0 0 18px rgba(255,255,255,.03)}
.nv-node.off{border-color:rgba(239,68,68,.65);background:rgba(239,68,68,.12);box-shadow:inset 0 0 18px rgba(239,68,68,.14)}
.nv-node-hd{display:flex;justify-content:space-between;align-items:center;font-size:12.5px;font-weight:700;color:#ffffff}
.nv-node-meta{font-size:11px;color:#9ca3af;margin-top:3px;font-family:ui-monospace,Consolas,monospace}
.nv-link-pipe{height:16px;display:flex;justify-content:center;align-items:center;margin:-6px 0 4px}
.nv-link-pipe svg{width:30px;height:16px}
.nv-flow-line{stroke:rgba(255,255,255,.45);stroke-width:1.8;stroke-dasharray:4 4;animation:nvFlow 1s linear infinite}
@keyframes nvFlow{from{stroke-dashoffset:16}to{stroke-dashoffset:0}}
.nv-floors{display:flex;flex-direction:column;gap:10px}
.nv-floor{position:relative;display:grid;grid-template-columns:108px 1.25fr 0.95fr 0.9fr 1fr;gap:10px;align-items:center;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.11);border-radius:13px;padding:11px 13px;cursor:pointer;transition:all .2s;backdrop-filter:blur(12px)}
.nv-floor:hover{border-color:rgba(255,255,255,.34);background:rgba(255,255,255,.075);transform:translateX(3px);box-shadow:0 8px 24px rgba(0,0,0,.3)}
.nv-floor.sel{border-color:#ffffff;box-shadow:0 0 0 1px rgba(255,255,255,.45),0 8px 24px rgba(0,0,0,.35)}
.nv-floor.has-err{border-color:rgba(239,68,68,.6)}
.nv-fl-tag{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:8px 6px;border-radius:10px;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.16)}
.nv-fl-code{font-size:18px;font-weight:900;color:#ffffff;letter-spacing:.5px}
.nv-fl-desc{font-size:10.5px;color:#9ca3af;margin-top:2px;text-align:center}
.nv-cell-t{font-size:11px;color:#d1d5db;font-weight:600;margin-bottom:5px;display:flex;align-items:center;justify-content:space-between}
.nv-pills{display:flex;flex-wrap:wrap;gap:5px}
.nv-pill{display:inline-flex;align-items:center;gap:4px;padding:3px 7px;border-radius:6px;font-size:11.5px;font-weight:600;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.14);color:#e5e7eb;white-space:nowrap}
.nv-pill.on{border-color:rgba(255,255,255,.24);background:rgba(255,255,255,.09);color:#ffffff}
.nv-pill.off{border-color:rgba(239,68,68,.65);background:rgba(239,68,68,.18);color:#fecaca;animation:nvBlink 1.5s infinite}
@keyframes nvBlink{0%,100%{opacity:1}50%{opacity:.55}}
.nv-dot{width:7px;height:7px;border-radius:50%;display:inline-block;flex-shrink:0}
.nv-dot.on{background:#10b981;box-shadow:0 0 7px rgba(16,185,129,.85)}
.nv-dot.off{background:#ef4444;box-shadow:0 0 7px rgba(239,68,68,.9)}
.nv-dot.wait{background:#6b7280}
.nv-bar-trk{height:5px;background:rgba(255,255,255,.12);border-radius:99px;overflow:hidden;margin-top:5px}
.nv-bar-fil{height:100%;border-radius:99px;background:linear-gradient(90deg,#d1d5db,#ffffff);box-shadow:0 0 8px rgba(255,255,255,.35);transition:width .5s ease}
.nv-led-row{display:flex;flex-wrap:wrap;gap:4px;margin-top:5px}
.nv-led{width:9px;height:9px;border-radius:3px;display:inline-block;transition:transform .15s}
.nv-led:hover{transform:scale(1.4)}
.nv-led.on{background:#e5e7eb;box-shadow:0 0 5px rgba(255,255,255,.55)}
.nv-led.off{background:#ef4444;box-shadow:0 0 6px rgba(239,68,68,.9)}
.nv-detail{margin-top:14px;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.18);border-radius:13px;padding:14px 16px;backdrop-filter:blur(12px)}
.nv-detail-hd{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;font-size:14px;font-weight:700;color:#ffffff}
.nv-detail-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}
.nv-dcard{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.11);border-radius:9px;padding:9px 11px;font-size:12px;color:#f3f4f6}
@media(max-width:1100px){
  .nv-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  .nv-main{grid-template-columns:1fr}
  .nv-floor{grid-template-columns:86px 1fr 1fr}
}
@media(max-width:680px){
  .nv-kpis{grid-template-columns:1fr}
  .nv-floor{grid-template-columns:1fr}
}
</style>

<div class="nv-stage" id="nvStage">
  <div class="nv-grid-bg"></div>
  <canvas id="nvCanvas"></canvas>
  <div class="nv-scanline" id="nvScanline"></div>
  <div class="nv-content">
    <div class="nv-hdr">
      <div class="nv-title-wrap">
        <span class="nv-pulse-dot" id="nvLiveDot"></span>
        <div>
          <div class="nv-title">ITAdmin 办公大楼 · 全息可视化运维巡检中心</div>
          <div class="nv-sub" id="nvClockLine">实时同步 · 严格只读采集 ｜ 最近快照：加载中...</div>
        </div>
      </div>
      <div class="nv-actions">
        <button type="button" class="nv-btn pri" id="nvScanBtn" onclick="nvRunLiveScan()">⚡ 实时全息扫描</button>
        <button type="button" class="nv-btn" onclick="nvToggleFullscreen()">⛶ 全屏大屏</button>
      </div>
    </div>

    <div class="nv-kpis">
      <div class="nv-kpi">
        <div class="nv-gauge-wrap">
          <svg class="nv-ring" viewBox="0 0 64 64">
            <circle cx="32" cy="32" r="26" fill="none" stroke="rgba(255,255,255,.14)" stroke-width="5"/>
            <circle id="nvScoreArc" cx="32" cy="32" r="26" fill="none" stroke="#ffffff" stroke-width="5" stroke-linecap="round" stroke-dasharray="163.36" stroke-dashoffset="163.36" transform="rotate(-90 32 32)" style="transition:stroke-dashoffset .8s ease,stroke .4s"/>
            <g class="nv-radar-arm"><line x1="32" y1="32" x2="32" y2="9" stroke="rgba(255,255,255,0.45)" stroke-width="1.5" stroke-linecap="round"/></g>
            <text id="nvScoreNum" x="32" y="36" text-anchor="middle" fill="#ffffff" font-size="14" font-weight="800">--</text>
          </svg>
          <div>
            <div class="nv-kpi-lbl">全楼综合健康度</div>
            <div style="font-size:15px;font-weight:700;color:#ffffff;margin:4px 0 2px" id="nvScoreLabel">等待快照</div>
            <div class="nv-kpi-sub" id="nvScoreSub">核心 · 交换 · AP · 门禁 · NAS</div>
          </div>
        </div>
      </div>
      <div class="nv-kpi">
        <div class="nv-kpi-lbl"><span>无线 AP 与在线终端</span><span style="color:#d1d5db">AC 实时</span></div>
        <div class="nv-kpi-val" id="nvApVal">-- / -- 台</div>
        <div class="nv-kpi-sub" id="nvApSub">关联在线终端 -- 台 · 平均信号 --</div>
      </div>
      <div class="nv-kpi">
        <div class="nv-kpi-lbl"><span>楼宇设备在线总览</span><span style="color:#d1d5db">全楼监控</span></div>
        <div class="nv-kpi-val" id="nvDevVal">-- / --</div>
        <div class="nv-kpi-sub" id="nvDevSub">交换机 · 打印机 · 门禁 · NAS 状态</div>
      </div>
    </div>

    <div class="nv-main">
      <div class="nv-backbone">
        <div class="nv-bb-title"><span>⚡ 核心光纤骨干链路</span><span id="nvBbState" style="font-size:11px;color:#ffffff;background:rgba(255,255,255,.12);padding:2px 7px;border-radius:4px">LIVE</span></div>
        <div id="nvBackboneBox"></div>
      </div>
      <div>
        <div class="nv-floors" id="nvFloorsBox"></div>
      </div>
    </div>

    <div class="nv-detail" id="nvDetailBox" style="display:none">
      <div class="nv-detail-hd"><span id="nvDetailTitle">楼层设备明细</span><button type="button" class="nv-btn" style="padding:3px 10px;font-size:12px" onclick="document.getElementById('nvDetailBox').style.display='none'">收起</button></div>
      <div class="nv-detail-grid" id="nvDetailGrid"></div>
    </div>
  </div>
</div>

<script id="nv-js">
(function(){
  const FLOORS = [
    { key:'5F', label:'5F', desc:'5F 办公区', apBucket:'5F',
      switches:[{name:'5F-SW',ip:'10.0.121.11',role:'数据'},{name:'5F-POE',ip:'10.0.120.12',role:'无线POE'}],
      printers:[{name:'五层打印机',ip:'10.0.16.51'}],
      doorRe:/(5层|5F|五层|五楼)/i },
    { key:'4F', label:'4F', desc:'4F 办公区', apBucket:'4F',
      switches:[{name:'CORP-4F-SW',ip:'10.0.121.9',role:'数据'},{name:'CORP-4F-POE',ip:'10.0.120.10',role:'无线POE'}],
      printers:[{name:'四层打印机',ip:'10.0.16.41'}],
      doorRe:/(4层|4F|四层|四楼)/i },
    { key:'3F', label:'3F', desc:'3F 办公区', apBucket:'3F',
      switches:[{name:'3F-SW',ip:'10.0.121.7',role:'数据'},{name:'3F-POE',ip:'10.0.120.8',role:'无线POE'}],
      printers:[{name:'三层打印机',ip:'10.0.16.31'}],
      doorRe:/(3层|3F|三层|三楼)/i },
    { key:'2F', label:'2F', desc:'2F 研发办公区', apBucket:'1F&2F',
      switches:[{name:'2F-SW-1',ip:'10.0.121.4',role:'数据1'},{name:'2F-SW-2',ip:'10.0.121.5',role:'数据2'},{name:'2F-POE',ip:'10.0.120.6',role:'无线POE'}],
      printers:[{name:'二层A区打印机',ip:'10.0.16.21'},{name:'二层B区打印机',ip:'10.0.26.22'}],
      doorRe:/(2层|2F|二层|二楼)/i },
    { key:'1F', label:'1F', desc:'1F 前台与办公区', apBucket:'1F&2F',
      switches:[],
      printers:[{name:'一层打印机',ip:'10.0.16.11'}],
      doorRe:/(1层|1F|一层|一楼|大厅|前台|大门|正门|员工通道|东门|西门|南门|北门)/i },
    { key:'B1&B2', label:'B1/B2', desc:'机房 · 车库', apBucket:'B1&B2',
      switches:[{name:'B1F-POE',ip:'10.0.120.3',role:'B1无线POE'}],
      printers:[],
      doorRe:/(B1|B2|负一|负二|地下|地库|机房|展厅)/i }
  ];

  let nvState = { health:null, deep:null, door:null, speed:null, updatedAt:'', selectedFloor:null };

  // 侧边栏同款算力粒子星网 Canvas 动效（含鼠标交互连线）
  function initCanvas(){
    const stage = document.getElementById('nvStage'), cv = document.getElementById('nvCanvas');
    if(!stage || !cv || cv.dataset.inited) return;
    cv.dataset.inited = '1';
    const ctx = cv.getContext('2d');
    let W=0, H=0, pts=[], mouse={x:-999, y:-999};
    function resize(){
      const r = stage.getBoundingClientRect();
      W = Math.max(300, Math.round(r.width));
      H = Math.max(400, Math.round(r.height));
      const dpr = Math.min(window.devicePixelRatio||1, 2);
      cv.width = W*dpr; cv.height = H*dpr;
      ctx.setTransform(dpr,0,0,dpr,0,0);
      const cnt = W < 700 ? 28 : 54;
      if(pts.length !== cnt){
        pts = Array.from({length:cnt}, ()=>({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*.36,vy:(Math.random()-.5)*.36,r:1.0+Math.random()*1.4}));
      }
    }
    stage.addEventListener('mousemove', e=>{
      const r = stage.getBoundingClientRect();
      mouse.x = e.clientX - r.left;
      mouse.y = e.clientY - r.top;
    });
    stage.addEventListener('mouseleave', ()=>{ mouse.x = -999; mouse.y = -999; });
    window.addEventListener('resize', resize);
    resize();
    (function loop(){
      requestAnimationFrame(loop);
      const sec = document.getElementById('v-net_viz');
      if(!sec || !sec.classList.contains('act')) return;
      if(Math.abs(stage.getBoundingClientRect().height - H) > 40) resize();
      ctx.clearRect(0,0,W,H);
      for(let i=0;i<pts.length;i++){
        const p=pts[i]; p.x+=p.vx; p.y+=p.vy;
        if(p.x<0||p.x>W) p.vx*=-1;
        if(p.y<0||p.y>H) p.vy*=-1;
        ctx.beginPath(); ctx.arc(p.x,p.y,p.r,0,Math.PI*2);
        ctx.fillStyle='rgba(255,255,255,0.4)'; ctx.fill();
        for(let j=i+1;j<pts.length;j++){
          const q=pts[j], dx=p.x-q.x, dy=p.y-q.y, d=dx*dx+dy*dy;
          if(d<15000){
            ctx.beginPath(); ctx.moveTo(p.x,p.y); ctx.lineTo(q.x,q.y);
            ctx.strokeStyle='rgba(255,255,255,'+((1-Math.sqrt(d)/122)*0.20).toFixed(3)+')';
            ctx.lineWidth=0.8; ctx.stroke();
          }
        }
        if(mouse.x > 0){
          const mx=p.x-mouse.x, my=p.y-mouse.y, md=mx*mx+my*my;
          if(md<22000){
            ctx.beginPath(); ctx.moveTo(p.x,p.y); ctx.lineTo(mouse.x,mouse.y);
            ctx.strokeStyle='rgba(255,255,255,'+((1-Math.sqrt(md)/148)*0.36).toFixed(3)+')';
            ctx.lineWidth=1; ctx.stroke();
          }
        }
      }
    })();
  }

  function updateClock(){
    const el = document.getElementById('nvClockLine');
    if(!el) return;
    const now = new Date();
    const pad = n=>String(n).padStart(2,'0');
    const t = `${now.getFullYear()}-${pad(now.getMonth()+1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
    el.textContent = `北京时间 ${t} ｜ 自动监控：2分钟探活 · 5分钟AP · 60秒刷新 ｜ 最近巡检：${nvState.updatedAt || '点击右侧「实时全息扫描」采集'}`;
  }
  setInterval(updateClock, 1000);

  function buildHostMap(){
    const m = {};
    const items = (nvState.health && nvState.health.items) || [];
    items.forEach(x=>{ if(x.host) m[x.host] = x; });
    return m;
  }

  function _matchSegmentFloor(seg){
    const s = String(seg || '').trim();
    if(!s) return null;
    // 1. 优先匹配「楼层-房号」（如 5-507办公室、4-411办公室、3-313办公室）
    const mDash = s.match(/(?:^|[^\d])([1-5])\s*[-－—]\s*\d{2,3}/);
    if(mDash) return mDash[1] + 'F';
    // 2. 匹配 B1/B2 专属通道与区域（仅看点位名称段，不被分组前缀误伤）
    if(/(B1|B2|负一|负二|地下|地库|机房|展厅|旋转门|员工通道|外卖|快递|贵宾室)/i.test(s)) return 'B1&B2';
    // 3. 匹配 3 位房间号（如 310办公室 -> 3F、411办公室 -> 4F、507 -> 5F）
    const mRoom = s.match(/(?:^|[^\d])([1-5])\d{2}(?:[^\d]|$)/);
    if(mRoom) return mRoom[1] + 'F';
    // 4. 匹配显式楼层文字
    if(/(5层|5F|五层|五楼)/i.test(s)) return '5F';
    if(/(4层|4F|四层|四楼)/i.test(s)) return '4F';
    if(/(3层|3F|三层|三楼)/i.test(s)) return '3F';
    if(/(2层|2F|二层|二楼)/i.test(s)) return '2F';
    if(/(1层|1F|一层|一楼|大厅|前台|大门|正门)/i.test(s)) return '1F';
    return null;
  }
  function matchDoorFloor(name, loc){
    const raw = String(name || '');
    // 物业门禁命名格式通常为「楼栋分组 - 实际门点名称 - 门口机1」，优先解析中间的实际门点段
    const parts = raw.split(/\s+-\s+/);
    if(parts.length >= 2){
      const hitUnit = _matchSegmentFloor(parts[1]);
      if(hitUnit) return hitUnit;
    }
    return _matchSegmentFloor(raw) || _matchSegmentFloor(loc) || '1F';
  }
  function groupDoorsByFloor(){
    const map = {'5F':[],'4F':[],'3F':[],'2F':[],'1F':[],'B1&B2':[]};
    const items = (nvState.door && nvState.door.items) || [];
    items.forEach(d=>{
      const fk = matchDoorFloor(d.name, d.location);
      (map[fk] || map['1F']).push(d);
    });
    return map;
  }

  function renderAll(){
    const hMap = buildHostMap();
    const doorMap = groupDoorsByFloor();
    const deep = nvState.deep || {};
    const tr = deep.traffic || null;
    const ap = deep.ap_floors || null;
    const ds = deep.dev_status || null;
    const nas = deep.nas || null;

    // 1. 综合健康度与 KPI
    let score = 100, issues = [], hasAny = false;
    const hItems = (nvState.health && nvState.health.items) || [];
    const hOn = hItems.filter(x=>x.online).length;
    if(hItems.length){ hasAny = true; if(hOn < hItems.length){ score -= (hItems.length-hOn)*12; issues.push(`${hItems.length-hOn}台网络/打印机离线`); } }
    if(ap && ap.ok){ hasAny = true; if(ap.fault>0){ score -= ap.fault*10; issues.push(`${ap.fault}台AP异常`); } }
    if(nas && nas.ok){ hasAny = true; if(!nas.online){ score -= 20; issues.push('NAS离线'); } }
    const dItems = (nvState.door && nvState.door.items) || [];
    const dOn = dItems.filter(x=>x.online).length;
    if(dItems.length){ hasAny = true; if(dOn < dItems.length){ score -= (dItems.length-dOn)*5; issues.push(`${dItems.length-dOn}台门禁离线`); } }
    score = Math.max(0, Math.min(100, score));

    const arc = document.getElementById('nvScoreArc');
    const sNum = document.getElementById('nvScoreNum');
    const sLbl = document.getElementById('nvScoreLabel');
    const sSub = document.getElementById('nvScoreSub');
    if(hasAny){
      const circ = 163.36;
      if(arc){
        arc.style.strokeDashoffset = (circ * (1 - score/100)).toFixed(2);
        arc.style.stroke = score>=90 ? '#ffffff' : (score>=75 ? '#d1d5db' : '#ef4444');
      }
      if(sNum) sNum.textContent = score;
      if(sLbl){ sLbl.textContent = score>=90?'全网运行极佳':(score>=75?'运行良好 · 轻微关注':'发现离线告警'); sLbl.style.color = score>=90?'#ffffff':(score>=75?'#e5e7eb':'#fca5a5'); }
      if(sSub) sSub.textContent = issues.length ? issues.join(' · ') : '全部核心、交换机、AP、打印机与门禁正常';
    }

    if(ap && ap.ok){
      document.getElementById('nvApVal').textContent = `${ap.normal} / ${ap.total} 台`;
      document.getElementById('nvApSub').textContent = `在线终端 ${ap.sta_total} 台${ap.avg_rssi!=null?' · 平均信号 '+ap.avg_rssi+' dBm':''}`;
    }
    const totDev = hItems.length + dItems.length + (nas&&nas.ok?1:0);
    const onDev = hOn + dOn + (nas&&nas.ok&&nas.online?1:0);
    if(totDev > 0){
      document.getElementById('nvDevVal').textContent = `${onDev} / ${totDev} 在线`;
      document.getElementById('nvDevSub').textContent = `网络&打印 ${hOn}/${hItems.length} · 门禁 ${dOn}/${dItems.length} · NAS ${nas&&nas.ok?(nas.online?'在线':'离线'):'待测'}`;
    }

    // 2. 左侧核心骨干拓扑
    const devMap = {};
    ((ds && ds.devices) || []).forEach(d=>{ devMap[d.ip] = d; });
    const bbNodes = [
      { title:'出口防火墙 CORP-FW', ip:'10.0.100.1', sub: devMap['10.0.100.1'] ? `CPU ${devMap['10.0.100.1'].cpu} · 内存 ${devMap['10.0.100.1'].memory}` : 'USG6000F-S125 · 双WAN出口', st: hMap['10.0.100.1'] },
      { title:'核心堆叠 CORP-Core-A', ip:'10.0.120.1', sub:'S310×2 核心交换 · Vlan 100', st: hMap['10.0.120.1'] },
      { title:'无线控制器 AC650-128AP', ip:'10.0.120.100', sub: devMap['10.0.120.100'] ? `CPU ${devMap['10.0.120.100'].cpu} · 内存 ${devMap['10.0.120.100'].memory}` : '全楼瘦 AP 集中管理', st: hMap['10.0.120.100'] }
    ];
    const pipeSvg = '<div class="nv-link-pipe"><svg viewBox="0 0 30 16"><line x1="15" y1="0" x2="15" y2="16" class="nv-flow-line"/></svg></div>';
    document.getElementById('nvBackboneBox').innerHTML = bbNodes.map((n,idx)=>{
      const cls = !n.st ? '' : (n.st.online ? 'on' : 'off');
      const dot = !n.st ? '<span class="nv-dot wait"></span>' : (n.st.online ? `<span style="color:#10b981;font-size:11px;font-weight:600">● ${n.st.ms!=null?n.st.ms+'ms':'在线'}</span>` : '<span style="color:#f87171;font-size:11px;font-weight:600">● 离线</span>');
      return `<div class="nv-node ${cls}"><div class="nv-node-hd"><span>${esc(n.title)}</span>${dot}</div><div class="nv-node-meta">${esc(n.ip)}</div><div style="font-size:11px;color:#9ca3af;margin-top:3px">${esc(n.sub)}</div></div>${idx<bbNodes.length-1?pipeSvg:''}`;
    }).join('');

    // 3. 右侧 6 层楼宇设备可视化矩阵
    const apFloorMap = {};
    ((ap && ap.floors) || []).forEach(f=>{ apFloorMap[f.floor] = f; });

    document.getElementById('nvFloorsBox').innerHTML = FLOORS.map(fl=>{
      let flErr = false;
      const swHtml = fl.switches.length ? fl.switches.map(sw=>{
        const st = hMap[sw.ip];
        if(st && !st.online) flErr = true;
        const c = !st ? '' : (st.online ? 'on' : 'off');
        const dot = !st ? 'wait' : (st.online ? 'on' : 'off');
        const msTxt = st && st.online && st.ms!=null ? ` ${st.ms}ms` : '';
        return `<span class="nv-pill ${c}" title="${sw.ip} (${sw.role})"><span class="nv-dot ${dot}"></span>${esc(sw.name)}${msTxt}</span>`;
      }).join('') : '<span style="font-size:11.5px;color:#64748b">直连核心 / 共享 2F 接入</span>';

      const apF = apFloorMap[fl.apBucket];
      if(apF && apF.fault > 0) flErr = true;
      const apNote = fl.apBucket === '1F&2F' ? ' (1F&2F合组)' : '';
      const apHtml = apF
        ? `<div style="font-size:12.5px;font-weight:700;color:#ffffff">${apF.normal}/${apF.ap_count} 台在线 <span style="font-size:11px;color:#9ca3af;font-weight:500">· ${apF.sta} 终端</span></div>
           <div class="nv-bar-trk"><div class="nv-bar-fil" style="width:${Math.min(100, Math.round(apF.normal*100/Math.max(1,apF.ap_count)))}%"></div></div>
           <div style="font-size:10.5px;color:#9ca3af;margin-top:3px">占比 ${apF.pct}%${apNote}${apF.fault?` · <span style="color:#f87171">异常${apF.fault}</span>`:''}</div>`
        : `<div style="font-size:11.5px;color:#6b7280">待采集 AC 楼层 AP${apNote}</div>`;

      const prtHtml = fl.printers.length ? fl.printers.map(p=>{
        const st = hMap[p.ip];
        if(st && !st.online) flErr = true;
        const c = !st ? '' : (st.online ? 'on' : 'off');
        const dot = !st ? 'wait' : (st.online ? 'on' : 'off');
        return `<span class="nv-pill ${c}" title="${p.ip}"><span class="nv-dot ${dot}"></span>${esc(p.name.replace('打印机',''))}</span>`;
      }).join('') : '<span style="font-size:11.5px;color:#64748b">无独立打印点</span>';

      const doors = doorMap[fl.key] || [];
      const dOk = doors.filter(x=>x.online).length;
      if(doors.length && dOk < doors.length) flErr = true;
      const doorHtml = doors.length
        ? `<div style="font-size:12px;font-weight:700;color:${dOk===doors.length?'#ffffff':'#fca5a5'}">${dOk} / ${doors.length} 台在线</div>
           <div class="nv-led-row">${doors.map(d=>`<span class="nv-led ${d.online?'on':'off'}" title="${esc(d.name)} (${d.online?'在线':'离线'})"></span>`).join('')}</div>`
        : `<div style="font-size:11.5px;color:#6b7280">${dItems.length?'本层无匹配门禁':'待采集门禁状态'}</div>`;

      let nasExtraHtml = '';
      if (fl.key === '5F') {
        const nasSt = nas && nas.ok ? { online: nas.online, ms: nas.ms } : null;
        if (nasSt && !nasSt.online) flErr = true;
        const nc = !nasSt ? '' : (nasSt.online ? 'on' : 'off');
        const ndot = !nasSt ? 'wait' : (nasSt.online ? 'on' : 'off');
        const nMs = nasSt && nasSt.online && nasSt.ms != null ? ` ${nasSt.ms}ms` : '';
        const nDisk = nas && nas.disk && nas.disk.total_tb ? `已用 ${nas.disk.used_gb}GB / ${nas.disk.total_tb}TB (${nas.disk.pct}%)` : 'DXP4800 本地业务存储';
        nasExtraHtml = `<div style="margin-top:5px"><span class="nv-pill ${nc}" title="10.0.16.100:9443 · ${esc(nDisk)}"><span class="nv-dot ${ndot}"></span>💾 绿联 NAS${nMs}</span><div style="font-size:10.5px;color:#94a3b8;margin-top:2px">${esc(nDisk)}</div></div>`;
      }

      const selCls = nvState.selectedFloor === fl.key ? ' sel' : '';
      return `<div class="nv-floor${flErr?' has-err':''}${selCls}" onclick="nvShowFloorDetail('${fl.key}')">
        <div class="nv-fl-tag"><span class="nv-fl-code">${fl.label}</span><span class="nv-fl-desc">${fl.desc}</span></div>
        <div><div class="nv-cell-t"><span>🔀 接入交换机</span><span>${fl.switches.length}台</span></div><div class="nv-pills">${swHtml}</div>${nasExtraHtml}</div>
        <div><div class="nv-cell-t"><span>📡 无线 AP</span></div>${apHtml}</div>
        <div><div class="nv-cell-t"><span>🖨️ 打印机</span></div><div class="nv-pills">${prtHtml}</div></div>
        <div><div class="nv-cell-t"><span>🚪 门禁终端</span><span>${doors.length?doors.length+'台':''}</span></div>${doorHtml}</div>
      </div>`;
    }).join('');

    if(nvState.selectedFloor) nvShowFloorDetail(nvState.selectedFloor, true);
  }

  window.nvShowFloorDetail = function(flKey, keepOpen=false){
    nvState.selectedFloor = flKey;
    const fl = FLOORS.find(x=>x.key===flKey);
    if(!fl) return;
    const hMap = buildHostMap(), doorMap = groupDoorsByFloor();
    const box = document.getElementById('nvDetailBox');
    const title = document.getElementById('nvDetailTitle');
    const grid = document.getElementById('nvDetailGrid');
    if(!box || !grid) return;
    title.textContent = `🏢 ${fl.label}（${fl.desc}）— 实时设备巡检明细`;
    const cards = [];
    fl.switches.forEach(sw=>{
      const st = hMap[sw.ip];
      cards.push(`<div class="nv-dcard"><div style="font-weight:700;color:#ffffff">🔀 ${esc(sw.name)} <span style="color:#9ca3af;font-weight:400">(${sw.role})</span></div><div style="color:#9ca3af;font-family:monospace;margin:3px 0">${sw.ip}</div><div>${!st?'未采集':(st.online?`<span style="color:#10b981;font-weight:600">● 在线 · 延迟 ${st.ms}ms (:${st.port})</span>`:'<span style="color:#f87171;font-weight:600">● 不可达/离线</span>')}</div></div>`);
    });
    if(fl.key==='5F'){
      const nas = nvState.deep && nvState.deep.nas;
      const nSt = nas && nas.ok ? (nas.online ? `<span style="color:#10b981;font-weight:600">● 在线 · 延迟 ${nas.ms!=null?nas.ms+'ms':'-'}</span>` : '<span style="color:#f87171;font-weight:600">● 离线</span>') : '未采集';
      const nDisk = nas && nas.disk && nas.disk.total_tb ? ` · 已用 ${nas.disk.used_gb}GB / ${nas.disk.total_tb}TB (${nas.disk.pct}%)` : '';
      cards.push(`<div class="nv-dcard"><div style="font-weight:700;color:#ffffff">💾 绿联 NAS (UGOS Pro)</div><div style="color:#9ca3af;font-family:monospace;margin:3px 0">10.0.16.100:9443</div><div>${nSt}${esc(nDisk)}</div></div>`);
    }
    fl.printers.forEach(p=>{
      const st = hMap[p.ip];
      cards.push(`<div class="nv-dcard"><div style="font-weight:700;color:#ffffff">🖨️ ${esc(p.name)}</div><div style="color:#9ca3af;font-family:monospace;margin:3px 0">${p.ip}</div><div>${!st?'未采集':(st.online?`<span style="color:#10b981;font-weight:600">● 在线 · 延迟 ${st.ms}ms</span>`:'<span style="color:#f87171;font-weight:600">● 休眠/离线</span>')}</div></div>`);
    });
    (doorMap[fl.key]||[]).forEach(d=>{
      cards.push(`<div class="nv-dcard"><div style="font-weight:700;color:#ffffff">🚪 ${esc(d.name)}</div><div style="color:#9ca3af;font-size:11px;margin:3px 0">${esc(d.location||'办公大楼')} · ${esc(d.sn||'-')}</div><div>${d.online?'<span style="color:#10b981;font-weight:600">● 在线正常</span>':'<span style="color:#f87171;font-weight:600">● 离线异常</span>'}</div></div>`);
    });
    grid.innerHTML = cards.length ? cards.join('') : '<div class="nv-dcard" style="color:#94a3b8">该楼层暂无明细设备记录，请先点击「实时全息扫描」</div>';
    box.style.display = 'block';
    if(!keepOpen) renderAll();
  };

  window.nvLoadSnapshot = async function(){
    initCanvas();
    try{
      const r = await fetch('/api/net/last-snapshot?t='+Date.now());
      const d = await r.json();
      if(d && d.ok && d.snapshot){
        nvState.health = d.snapshot.health || nvState.health;
        nvState.deep = d.snapshot.deep || nvState.deep;
        nvState.door = d.snapshot.door || nvState.door;
        nvState.speed = d.snapshot.speed || nvState.speed;
        nvState.updatedAt = d.updated_at || nvState.updatedAt;
      }
    }catch(e){}
    renderAll();
    updateClock();
  };

  window.nvRunLiveScan = async function(){
    const btn = document.getElementById('nvScanBtn');
    const line = document.getElementById('nvScanline');
    if(btn){ btn.disabled = true; btn.textContent = '⏳ 全息激光扫描中...'; }
    if(line) line.classList.add('scanning');
    try{
      const [h, dp, dr] = await Promise.all([
        fetch('/api/net/health-check?t='+Date.now()).then(r=>r.json()).catch(()=>null),
        fetch('/api/net/deep-inspect?t='+Date.now()).then(r=>r.json()).catch(()=>null),
        fetch('/api/net/door-status?t='+Date.now()).then(r=>r.json()).catch(()=>null),
      ]);
      if(h) nvState.health = h;
      if(dp && dp.ok) nvState.deep = dp;
      if(dr) nvState.door = dr;
      const now = new Date();
      const pad = n=>String(n).padStart(2,'0');
      nvState.updatedAt = `${now.getFullYear()}-${pad(now.getMonth()+1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
      renderAll();
      updateClock();
      if(window.toast) window.toast('全息可视化巡检完成');
    }finally{
      if(btn){ btn.disabled = false; btn.textContent = '⚡ 实时全息扫描'; }
      if(line) line.classList.remove('scanning');
    }
  };

  window.nvToggleFullscreen = function(){
    const st = document.getElementById('nvStage');
    if(!st) return;
    if(!document.fullscreenElement) st.requestFullscreen && st.requestFullscreen();
    else document.exitFullscreen && document.exitFullscreen();
  };

  // 大屏每 60 秒自动静默拉取最新监控快照
  setInterval(function(){
    const sec = document.getElementById('v-net_viz');
    const btn = document.getElementById('nvScanBtn');
    const visible = (sec && sec.classList.contains('act')) || !!document.fullscreenElement;
    if(visible && (!btn || !btn.disabled)) nvLoadSnapshot();
  }, 60000);

  const navBtn = document.querySelector('button[data-v="net_viz"]');
  if(navBtn) navBtn.addEventListener('click', ()=>setTimeout(window.nvLoadSnapshot, 60));
})();
</script>
</section>

<!-- IT网络运维：一键巡检与外网测速 -->
<section id="v-net_check" class="view">
<!--ITAdmin_V83_SCHED_CARD_START-->
<div class="card" id="netSchedCard" style="margin-bottom:16px;">
  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
    <div>
      <strong style="font-size:15px;">⏰ 定时自动巡检与邮件日报</strong>
      <span id="nsNowCn" style="font-size:12px;color:#6b7280;margin-left:10px;"></span>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button type="button" class="btn pri sm" id="nsSaveBtn">保存定时设置</button>
      <button type="button" class="btn sm" id="nsRunNowBtn">⚡ 立即巡检并发送日报</button>
    </div>
  </div>
  <div style="display:flex;flex-wrap:wrap;gap:14px;align-items:center;font-size:13px;margin-bottom:10px;">
    <label style="display:inline-flex;align-items:center;gap:6px;font-weight:600;cursor:pointer;"><input type="checkbox" id="nsEnabled"> 启用定时巡检</label>
    <div style="display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;">
      <span style="color:#4b5563;">周期：</span>
      <label style="cursor:pointer;"><input type="checkbox" class="ns-wd" value="1" checked> 周一</label>
      <label style="cursor:pointer;"><input type="checkbox" class="ns-wd" value="2" checked> 周二</label>
      <label style="cursor:pointer;"><input type="checkbox" class="ns-wd" value="3" checked> 周三</label>
      <label style="cursor:pointer;"><input type="checkbox" class="ns-wd" value="4" checked> 周四</label>
      <label style="cursor:pointer;"><input type="checkbox" class="ns-wd" value="5" checked> 周五</label>
      <label style="cursor:pointer;"><input type="checkbox" class="ns-wd" value="6"> 周六</label>
      <label style="cursor:pointer;"><input type="checkbox" class="ns-wd" value="7"> 周日</label>
    </div>
    <label style="display:inline-flex;align-items:center;gap:6px;">
      <span style="color:#4b5563;">时间：</span>
      <input type="time" id="nsTime" value="09:30" style="border:1px solid #d1d5db;border-radius:7px;padding:4px 8px;font-size:13.5px;">
    </label>
  </div>
  <div style="display:flex;flex-wrap:wrap;gap:14px;align-items:center;font-size:13px;">
    <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="nsSendMail" checked> 巡检完自动发邮件日报</label>
    <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="nsOnlyAlert"> 仅发现离线异常时发邮件</label>
    <input type="text" id="nsTo" placeholder="收件人邮箱（留空则自动使用维保邮件配置的收件人，多个用逗号分隔）" style="flex:1;min-width:260px;border:1px solid #d1d5db;border-radius:7px;padding:6px 10px;font-size:13px;">
  </div>
  <div style="margin-top:6px;font-size:12px;color:#6b7280;">💡 邮箱配置请在 <a href="javascript:void(0)" onclick="var b=document.querySelector('[data-v=renewals]');if(b)b.click();" style="color:#111;font-weight:600;text-decoration:underline;">维保与续费预警</a> 中设置</div>
  <div id="nsStatus" style="margin-top:10px;padding:8px 12px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;font-size:12.5px;color:#4b5563;">加载定时巡检状态中...</div>
</div>
<!--ITAdmin_V83_SCHED_CARD_END-->
<!--ITAdmin_V9_DEEP_CARDS_START-->
<style id="v9-deep-css">
.v9-bar{height:6px;background:#eef0f2;border-radius:99px;margin-top:5px;overflow:hidden;min-width:60px;}
.v9-bar i{display:block;height:100%;background:#111;border-radius:99px;}
.v9-bar i.out{background:#6b7280;}
.v9-grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-bottom:16px;}
.v9-grid2 > .card{min-width:0;overflow:hidden;}
@media(max-width:960px){.v9-grid2{grid-template-columns:1fr;}}
</style>

<div class="card" style="margin-bottom:16px;">
  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
    <div>
      <strong style="font-size:15px;">📊 接口流量占用（防火墙只读 SSH）</strong>
      <span id="v9TrSum" style="font-size:12.5px;color:#6b7280;margin-left:10px;"></span>
    </div>
    <button type="button" class="btn sm" id="v9RunDeepBtn">刷新深度数据</button>
  </div>
  <div class="tbl-wrap">
    <table class="tbl">
      <thead><tr><th>接口 / 线路</th><th>300s 入向</th><th>300s 出向</th><th>入/出利用率</th><th>速率峰值 入/出</th><th>累计收 / 发</th><th>错误包</th><th>状态</th></tr></thead>
      <tbody id="v9TrTb"><tr><td colspan="8" class="muted" style="text-align:center;padding:16px;">点击「一键全网巡检 + 测速」自动同步采集防火墙实时流量（严格只读）</td></tr></tbody>
    </table>
  </div>
</div>

<div class="v9-grid2">
  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
      <strong style="font-size:15px;">📡 AP 分楼层工作状态</strong>
      <span id="v9ApSum" style="font-size:12px;color:#6b7280;"></span>
    </div>
    <div class="tbl-wrap">
      <table class="tbl">
        <thead><tr><th>楼层分组</th><th>AP 数量</th><th>占比</th><th>关联终端</th></tr></thead>
        <tbody id="v9ApTb"><tr><td colspan="4" class="muted" style="text-align:center;padding:16px;">随「一键全网巡检」自动更新</td></tr></tbody>
      </table>
    </div>
    <div id="v9ApFoot" style="margin-top:8px;font-size:12px;color:#6b7280;"></div>
  </div>

  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
      <strong style="font-size:15px;">🗄️ NAS 运行状况（UGOS Pro）</strong>
      <button type="button" class="btn sm" id="v9NasBtn">检测 NAS 在线</button>
    </div>
    <div id="v9NasBox" style="padding:14px 16px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;font-size:13.5px;color:#374151;">
      随「一键全网巡检」自动检测 10.0.16.100:9443 正常在线状态
    </div>
  </div>
</div>

<div class="card" style="margin-bottom:16px;">
  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
    <strong style="font-size:15px;">🖥️ 防火墙与无线 AC 运行状态</strong>
    <span id="v9DevAt" style="font-size:12px;color:#6b7280;"></span>
  </div>
  <div class="tbl-wrap">
    <table class="tbl">
      <thead><tr><th>设备</th><th>型号 / 版本</th><th>运行时长</th><th>CPU / 内存</th><th>设备时间</th></tr></thead>
      <tbody id="v9DevTb"><tr><td colspan="5" class="muted" style="text-align:center;padding:14px;">随「一键全网巡检」自动更新</td></tr></tbody>
    </table>
  </div>
</div>
<!--ITAdmin_V9_DEEP_CARDS_END-->
  <div class="card">
    <div class="bar" style="justify-content:space-between;margin-bottom:0">
      <div><b>⚡ 全网一键只读巡检 &amp; 外网实时测速</b><div class="muted" id="hcTime">点击右侧按钮即可并发检测防火墙、核心、AC、AP网段、全楼10台交换机与外网实时下行速率</div></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn pri" id="btnRunAll" onclick="runFullCheck()">⚡ 一键全网巡检 + 测速</button>
        <button class="btn" id="btnOnlyNet" onclick="runHealthOnly()">仅检测设备在线</button>
        <button class="btn" id="btnOnlySpd" onclick="runSpeedOnly()">仅测外网速率</button>
      </div>
    </div>
  </div>
  <div class="kpis">
    <div class="card"><div class="muted">全网设备在线率</div><div class="kv" id="hc_rate">- / 22</div><div class="muted" id="hc_rate_sub">含核心 + 10台交换机 + 5台打印机</div></div>
    <div class="card"><div class="muted">外网实时下行速率</div><div class="kv" id="hc_mbps">- Mbps</div><div class="muted" id="hc_mbs">等待测速</div></div>
    <div class="card"><div class="muted">当前外网出口 IP</div><div class="kv" id="hc_ip" style="font-size:20px">-</div><div class="muted" id="hc_node">测速节点：-</div></div>
    <div class="card"><div class="muted">无线 AP 在线检测 (Vlan30)</div><div class="kv" id="hc_ap">- / - 台</div><div class="muted" id="hc_ap_sub">5F×9 · 4F×12 · 3F×13 · 2F×21 · B1×6</div></div>
  </div>
  <div class="grid2">
    <div class="card">
      <div class="bar" style="justify-content:space-between;margin-bottom:8px"><b>🛡️ 核心骨干 &amp; 外网线路状态</b><button class="btn sm" onclick="runGroupCheck('core',this)">一键检测</button></div>
      <div class="twrap"><table><thead><tr><th>分组</th><th>设备 / 节点</th><th>地址</th><th>状态与延迟</th></tr></thead><tbody id="hcCoreTb"><tr><td colspan="4" class="muted" style="text-align:center;padding:20px">点击右上角「一键检测」开始</td></tr></tbody></table></div>
    </div>
    <div class="card">
      <div class="bar" style="justify-content:space-between;margin-bottom:8px"><b>🔀 全楼接入交换机实时状态（10台）</b><button class="btn sm" onclick="runGroupCheck('sw',this)">一键检测</button></div>
      <div class="twrap"><table><thead><tr><th>交换机</th><th>管理 IP</th><th>在线状态与延迟</th></tr></thead><tbody id="hcSwTb"><tr><td colspan="3" class="muted" style="text-align:center;padding:20px">点击右上角「一键检测」开始</td></tr></tbody></table></div>
    </div>
  </div>
  <div class="grid2">
    <div class="card">
      <div class="bar" style="justify-content:space-between;margin-bottom:8px"><b>🖨️ 网络打印机实时状态（5台）</b><button class="btn sm" onclick="runGroupCheck('prt',this)">一键检测</button></div>
      <div class="twrap"><table><thead><tr><th>打印机名称</th><th>IP 地址</th><th>在线状态与延迟</th><th>管理</th></tr></thead><tbody id="hcPrtTb"><tr><td colspan="4" class="muted" style="text-align:center;padding:18px">点击右上角「一键检测」开始</td></tr></tbody></table></div>
    </div>
    <div class="card">
      <div class="bar" style="justify-content:space-between;margin-bottom:8px"><b>📡 无线 AP 在线扫描明细（10.0.30.x）</b><button class="btn sm" id="btnOnlyAp" onclick="runApScan()">一键检测 (61台)</button></div>
      <div id="hcApList" class="muted" style="max-height:260px;overflow-y:auto;display:flex;flex-wrap:wrap;gap:6px;align-content:flex-start">点击右上角「一键检测」开始扫描</div>
    </div>
  </div>
  <div class="card">
    <div class="bar" style="justify-content:space-between;margin-bottom:8px">
      <div><b>🚪 门禁设备实时在线状态</b> <span id="hcDoorSum" class="muted" style="margin-left:8px"></span></div>
      <div style="display:flex;gap:8px">
        <button class="btn sm" onclick="openDoorCfg()">⚙️ 配置接口</button>
        <button class="btn sm" id="btnOnlyDoor" onclick="runDoorCheck()">一键检测</button>
      </div>
    </div>
    <div class="twrap"><table><thead><tr><th>门禁名称</th><th>UID / 编号</th><th>位置 / 区域</th><th>在线状态</th></tr></thead><tbody id="hcDoorTb"><tr><td colspan="4" class="muted" style="text-align:center;padding:18px">请先点击右上角「⚙️ 配置接口」填入门禁账号密码并保存</td></tr></tbody></table></div>
  </div>
</section>
<!-- IT网络运维：防火墙与外网 -->
<section id="v-net_fw" class="view">
  <div class="alert"><span>🔒 <b>只读运维模式</b>：本模块仅用于查看网络架构配置、账号台账及只读打开设备管理页，不会向防火墙或交换机写入任何配置。</span></div>
  <div class="grid2">
    <div class="card">
      <div class="bar" style="justify-content:space-between"><b>🛡️ 防火墙管理入口（只读查看）</b><span id="p_fw" class="badge b-idle">未检测</span></div>
      <div class="bar">
        <a class="btn pri" href="https://10.0.100.1:8443" target="_blank" rel="noopener noreferrer" style="text-decoration:none">打开内网防火墙 Web (10.0.100.1:8443) ↗</a>
        <a class="btn" href="https://203.0.113.2:8443" target="_blank" rel="noopener noreferrer" style="text-decoration:none">电信远程 Web (:8443) ↗</a>
        <button class="btn" onclick="probeNet('10.0.100.1',8443,'p_fw')">检测在线</button>
      </div>
      <div class="twrap"><table>
        <tr><th>项目</th><th>配置详情</th><th>操作</th></tr>
        <tr><td>AAA 管理员账号</td><td><code>admin</code></td><td><button class="btn sm" onclick="copyTxt('admin')">复制</button></td></tr>
        <tr><td>AAA 管理员密码</td><td><code class="sec" data-v="CHANGE_ME_PASS">••••••••</code></td><td><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_PASS')">复制</button></td></tr>
        <tr><td>通用 Console / SSH 密码</td><td><code class="sec" data-v="CHANGE_ME_PASS">••••••••</code></td><td><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_PASS')">复制</button></td></tr>
        <tr><td>WAN 接口分配</td><td colspan="2"><b>9口</b>：电信 Wan ｜ <b>8口</b>：联通 Wan</td></tr>
        <tr><td>LAN 互联聚合口</td><td colspan="2"><code>int Eth-trunk 0 - Lan-route</code> ｜ IP: <b>10.0.100.1/24</b> ｜ 成员端口：Ge6、Ge7</td></tr>
      </table></div>
    </div>
    <div class="card">
      <b>🌐 双线外网专线配置（静态 IP）</b>
      <div class="twrap" style="margin-top:12px"><table>
        <tr><th>运营商</th><th>参数项</th><th>配置值</th></tr>
        <tr><td rowspan="4"><b>电信</b><br><span class="muted">支持远程管理</span></td><td>静态 IP 段</td><td><code>203.0.113.2 - 203.0.113.6</code></td></tr>
        <tr><td>网关</td><td><code>203.0.113.1</code></td></tr>
        <tr><td>子网掩码</td><td><code>255.255.255.248</code></td></tr>
        <tr><td>DNS</td><td><code>223.5.5.5</code> / <code>114.114.114.114</code></td></tr>
        <tr><td rowspan="2"><b>联通</b></td><td>用户 IP 段</td><td><code>198.51.100.1 - 198.51.100.4</code></td></tr>
        <tr><td>互联 IP / 网关</td><td><code>198.51.100.11/30</code>（网关 <code>198.51.100.10</code>）</td></tr>
        <tr><td><b>远程端口</b></td><td>示例端口映射</td><td>防火墙 Web: <b>8443</b> ｜ AC-Web: <b>8444</b> ｜ 核心 SSH: <b>2222</b></td></tr>
      </table></div>
    </div>
  </div>
</section>

<!-- IT网络运维：AP与无线管理 -->
<section id="v-net_ap" class="view">
  <div class="grid2">
    <div class="card">
      <div class="bar" style="justify-content:space-between"><b>📡 AC 无线控制器（只读查看）</b><span id="p_ac" class="badge b-idle">未检测</span></div>
      <div class="bar">
        <a class="btn pri" href="https://10.0.120.100" target="_blank" rel="noopener noreferrer" style="text-decoration:none">打开内网 AC Web (10.0.120.100) ↗</a>
        <a class="btn" href="https://203.0.113.2:8444" target="_blank" rel="noopener noreferrer" style="text-decoration:none">电信远程 AC Web (:8444) ↗</a>
        <button class="btn" onclick="probeNet('10.0.120.100',443,'p_ac')">检测在线</button>
      </div>
      <div class="twrap"><table>
        <tr><th>配置项</th><th>内容</th><th>操作</th></tr>
        <tr><td>管理 Vlan 100 IP</td><td><code>10.0.120.100</code></td><td><button class="btn sm" onclick="copyTxt('10.0.120.100')">复制</button></td></tr>
        <tr><td>AP 管理 Vlan 30</td><td colspan="2"><code>10.0.30.1/24</code>（网关在 AC 上，核心仅透传 Vlan30 并路由到 AC）</td></tr>
        <tr><td>AC 登录账号 / 密码</td><td><code>admin</code> / <code class="sec" data-v="CHANGE_ME_PASS">••••••••</code></td><td><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_PASS')">复制</button></td></tr>
        <tr><td>AC-AP / AC-AC DTLS 密钥</td><td><code class="sec" data-v="CHANGE_ME_PASS">••••••••</code></td><td><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_PASS')">复制</button></td></tr>
        <tr><td>AP 用户名 / 密码</td><td><code>ap_admin</code> / <code class="sec" data-v="CHANGE_ME_PASS">••••••••</code></td><td><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_PASS')">复制</button></td></tr>
        <tr><td>离线 VAP 密钥</td><td><code class="sec" data-v="CHANGE_ME_PASS">••••••••</code></td><td><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_PASS')">复制</button></td></tr>
      </table></div>
    </div>
    <div class="card">
      <b>📶 全楼无线 Wi-Fi (SSID) 规划表（示例）</b>
            <div class="twrap" style="margin-top:12px"><table>
        <tr><th>SSID 名称</th><th>频段/范围</th><th>VLAN</th><th>Wi-Fi 密码</th><th>策略与备注</th><th class="act-col">操作</th></tr>
        <tr><td><b>CORP-5G</b> / <b>CORP-2.4G</b></td><td>全楼（2.4G/5G分开）</td><td>Vlan 10</td><td><code class="sec" data-v="CHANGE_ME_WIFI">••••••••</code></td><td>公司办公无线</td><td class="act-col"><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_WIFI')">复制</button></td></tr>
        <tr><td><b>CORP-IOT</b></td><td>专用无线</td><td>Vlan 40</td><td><code class="sec" data-v="CHANGE_ME_WIFI">••••••••</code></td><td>物联网与展屏设备专用</td><td class="act-col"><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_WIFI')">复制</button></td></tr>
        <tr><td><b>CORP-Guest</b></td><td>全楼（5G+2.4G合一）</td><td>Vlan 32</td><td><code class="sec" data-v="CHANGE_ME_GUEST">••••••••</code></td><td>限速10M、终端隔离、ACL拦截内网</td><td class="act-col"><button class="btn sm" onclick="togSec(this)">显示</button> <button class="btn sm" onclick="copyTxt('CHANGE_ME_GUEST')">复制</button></td></tr>
      </table></div>
    </div>
  </div>
</section>

<!-- IT网络运维：核心与接入交换机 -->
<section id="v-net_sw" class="view">
  <div class="card">
    <div class="bar" style="justify-content:space-between">
      <b>🔀 核心交换机与统一登录信息（只读档案）</b>
      <div style="display:flex;gap:8px">
        <span id="p_core" class="badge b-idle">未检测</span>
        <button class="btn sm" onclick="probeNet('10.0.120.1',22,'p_core')">检测核心 SSH</button>
        <button class="btn sm pri" onclick="probeAllSw()">一键批量检测全楼交换机</button>
      </div>
    </div>
    <div class="twrap"><table>
      <tr><th>设备/参数</th><th>地址/端口</th><th>账号/密码</th><th>快捷命令（只读查看）</th></tr>
      <tr><td><b>CORP-Core-A 核心堆叠交换机（Vlan 100）</b></td><td>内网 <code>10.0.120.1/24</code> ｜ 远程 SSH <code>:2222</code></td><td>Console/SSH 通用：<code class="sec" data-v="CHANGE_ME_PASS">••••••••</code> <button class="btn sm" onclick="togSec(this)">显</button></td><td><button class="btn sm" onclick="copyTxt('ssh admin@10.0.120.1')">复制内网SSH</button> <button class="btn sm" onclick="copyTxt('ssh -p 2222 admin@203.0.113.2')">复制远程SSH</button></td></tr>
      <tr><td><b>接入交换机统一账号</b></td><td>管理网段 <code>10.0.120.x</code> / <code>10.0.121.x</code></td><td><code>admin</code> / <code class="sec" data-v="CHANGE_ME_PASS">••••••••</code> <button class="btn sm" onclick="togSec(this)">显</button></td><td><button class="btn sm" onclick="copyTxt('CHANGE_ME_PASS')">复制密码</button></td></tr>
    </table></div>
  </div>
  <div class="card">
    <b>🏢 全楼接入交换机 Eth-Trunk 与管理 IP 清单（10台）</b>
    <div class="twrap" style="margin-top:10px"><table>
      <thead><tr><th>楼层</th><th>设备名称</th><th>上联聚合口</th><th>管理 IP</th><th>在线状态</th><th>操作</th></tr></thead>
      <tbody id="swTb"></tbody>
    </table></div>
  </div>
</section>

<!-- IT网络运维：VLAN与子网规划 -->
<section id="v-net_vlan" class="view">
  <div class="card">
    <b>🗺️ 全楼 VLAN 与子网规划表（示例）</b>
    <div class="twrap" style="margin-top:10px"><table>
      <tr><th>VLAN ID</th><th>业务用途</th><th>网段 / 网关</th><th>所属区域/说明</th></tr>
      <tr><td><b>Vlan 10</b></td><td>公司办公无线</td><td><code>10.0.10.0/24</code></td><td>办公 5G / 2.4G Wi-Fi</td></tr>
      <tr><td><b>Vlan 16</b></td><td>公司办公有线</td><td><code>10.0.16.0/24</code></td><td>办公有线网（含本地服务器 / NAS）</td></tr>
      <tr><td><b>Vlan 26</b></td><td>研发专用有线</td><td><code>10.0.26.0/24</code></td><td>研发部有线网</td></tr>
      <tr><td><b>Vlan 30</b></td><td>AP 管理网段</td><td><code>10.0.30.1/24</code></td><td>网关在无线 AC 上，核心透传并路由到 AC</td></tr>
      <tr><td><b>Vlan 32</b></td><td>访客无线</td><td><code>10.0.32.0/24</code></td><td>访客隔离与限速策略</td></tr>
      <tr><td><b>Vlan 100</b></td><td>网络设备管理</td><td><code>10.0.120.1/24</code></td><td>核心 / AC / 接入交换机管理网段</td></tr>
      <tr><td><b>Eth-trunk 0</b></td><td>防火墙-核心互联</td><td><code>10.0.100.1/24</code></td><td>出口防火墙与核心交换机聚合上联口</td></tr>
    </table></div>
  </div>
</section>
<!-- 维保与续费预警 -->
<section id="v-renewals" class="view">
  <div class="kpis" id="renKpis"></div>
  <div class="card">
    <div class="bar">
      <input id="ren_q" placeholder="搜索项目名称、供应商、联系人、备注..." style="flex:1;min-width:200px" oninput="loadRenewals()">
      <select id="ren_cat" onchange="loadRenewals()"><option value="">全部分类</option><option>网络专线</option><option>安全与软件授权</option><option>设备质保维保</option><option>域名与证书</option><option>行政合同/租赁</option><option>其他</option></select>
      <select id="ren_lvl" onchange="loadRenewals()"><option value="">全部预警状态</option><option>已过期</option><option>即将到期</option><option>正常</option><option>已停用</option></select>
      <button class="btn" onclick="openMailCfg()">⚙️ 邮件预警配置</button>
      <button class="btn" onclick="notifyRenNow()">📧 立即发预警邮件</button>
      <button class="btn pri" onclick="openRenModal()">+ 新增维保/续费</button>
    </div>
    <div class="twrap"><table><thead><tr>
      <th>预警状态</th><th>项目名称</th><th>分类</th><th>供应商/运营商</th><th>到期日期</th><th>剩余天数</th><th>续费周期/金额</th><th>提前提醒</th><th>备注</th><th class="act-col">操作</th>
    </tr></thead><tbody id="renTb"></tbody></table></div>
  </div>
</section>
<section id="v-door" class="view"><div class="card" style="padding:0;overflow:hidden"><div style="padding:8px 14px;background:#f8fafc;border-bottom:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center"><span class="muted">当前嵌入：https://door.example.com/</span><div style="display:flex;gap:8px"><button class="btn sm" onclick="document.getElementById('doorFrame').src=(location.protocol==='https:'?'https://'+location.hostname+':8444/':'http://'+location.hostname+':8089/')">刷新</button><a class="btn sm" href="https://door.example.com/" target="_blank" rel="noopener noreferrer" style="text-decoration:none;color:inherit">新窗口打开 ↗</a></div></div><iframe id="doorFrame" allow="camera *; microphone *; fullscreen" src="about:blank" style="width:100%;height:calc(100vh - 150px);border:none;display:block"></iframe></div></section>

<section id="v-settings" class="view">
  <div class="grid2">
    <div class="card">
      <b>修改当前账号密码</b>
      <div class="fg" style="margin-top:12px"><label>原密码</label><input id="pw_old" type="password"></div>
      <div class="fg" style="margin-top:10px"><label>新密码（至少4位）</label><input id="pw_new" type="password"></div>
      <button class="btn pri" style="margin-top:12px" onclick="changePw()">保存新密码</button>
    </div>
    <div class="card">
      <b>新增登录账号（管理员 / 只读查看员）</b>
      <div class="fgrid" style="margin-top:12px">
        <div class="fg"><label>用户名</label><input id="nu_user"></div>
        <div class="fg"><label>显示姓名</label><input id="nu_name"></div>
        <div class="fg"><label>初始密码</label><input id="nu_pass" type="password"></div>
        <div class="fg"><label>权限角色</label><select id="nu_role"><option value="admin">管理员（可编辑）</option><option value="viewer">只读查看员</option></select></div>
      </div>
            <div class="fg" style="margin-top:10px"><label>允许显示的模块权限</label>
        <div style="display:flex;gap:12px;flex-wrap:wrap;font-size:13px;padding:6px 0">
          <label><input type="checkbox" class="nu_mod" value="dash" checked> 总览仪表盘</label>
          <label><input type="checkbox" class="nu_mod" value="asset" checked onchange="syncAssetSubCbs('nu_mod',this)"> 资产管理</label>
          <span style="display:inline-flex;gap:8px;background:#f4f4f5;padding:2px 8px;border-radius:6px">
            <label><input type="checkbox" class="nu_mod" value="asset_it" checked onchange="syncAssetParentCb('nu_mod')"> IT资产</label>
            <label><input type="checkbox" class="nu_mod" value="asset_admin" checked onchange="syncAssetParentCb('nu_mod')"> 行政资产</label>
          </span>
          <label><input type="checkbox" class="nu_mod" value="net" checked> IT网络运维</label>
          <label><input type="checkbox" class="nu_mod" value="renewals" checked> 维保续费</label>
          <label><input type="checkbox" class="nu_mod" value="door" checked> 门禁管理</label>
          <label><input type="checkbox" class="nu_mod" value="settings"> 账号设置</label>
        </div>
      </div>
      <button class="btn pri" style="margin-top:12px" onclick="addUser()">创建账号</button>
    </div>
  </div>
  <div class="card"><b>已有账号列表</b><div class="twrap" style="margin-top:10px"><table><thead><tr><th>ID</th><th>用户名</th><th>姓名</th><th>角色</th><th>可见模块权限</th><th>创建时间</th><th>操作</th></tr></thead><tbody id="utb"></tbody></table></div></div>
</section>
</div></main></div>

<div class="modal" id="mAsset"><div class="box"><div class="mhdr"><span id="mTitle">新增资产</span><button class="btn sm" onclick="cls('mAsset')">✕</button></div>
<div class="mbdy"><input type="hidden" id="f_id"><div class="fgrid">
<div class="fg"><label>所属模块 *</label><select id="f_asset_domain" onchange="syncCatOpts()"><option value="IT资产">IT资产</option><option value="行政资产">行政资产</option></select></div>
<div class="fg"><label>资产分类 *</label><select id="f_category_sel" onchange="onComboSel('f_category',true)"></select><input id="f_category" placeholder="输入自定义分类" style="display:none;margin-top:6px"></div>
<div class="fg"><label>资产编号</label><div style="display:flex;gap:6px"><input id="f_asset_code" style="flex:1"><button class="btn sm" onclick="genCode()">自动生成</button></div></div>
<div class="fg"><label>状态</label><select id="f_status"><option>使用中</option><option>闲置</option><option>维修中</option><option>已报废</option></select></div>
<div class="fg"><label>归属主体</label><input id="f_entity" value="示例公司"></div>
<div class="fg"><label>品牌</label><select id="f_brand_sel" onchange="onComboSel('f_brand')"></select><input id="f_brand" placeholder="输入其他品牌" style="display:none;margin-top:6px"></div>
<div class="fg"><label>资产名称 *</label><input id="f_name"></div>
<div class="fg"><label>型号</label><input id="f_model"></div>
<div class="fg"><label>序列号 (S/N)</label><input id="f_serial_number"></div>
<div class="fg"><label>数量</label><input id="f_quantity" type="number" min="1" value="1"></div>
<div class="fg"><label>购入价格 (元)</label><input id="f_price" type="number" step="0.01"></div>
<div class="fg"><label>折旧年限(年) / 残值率(%)</label><div style="display:flex;gap:6px"><input id="f_depreciation_years" type="number" min="1" value="3" style="width:50%"><input id="f_residual_rate" type="number" step="0.5" value="5" style="width:50%"></div></div>
<div class="fg"><label>购货渠道</label><input id="f_channel"></div>
<div class="fg"><label>发放/启用日期</label><input id="f_issue_date" type="date"></div>
<div class="fg"><label>当前使用人</label><input id="f_current_user"></div>
<div class="fg"><label>使用部门</label><input id="f_department"></div>
<div class="fg"><label>所在楼层 / 位置</label><select id="f_location_sel" onchange="onComboSel('f_location')"></select><input id="f_location" placeholder="输入其他楼层或位置" style="display:none;margin-top:6px"></div>
<div class="fg"><label>领用日期</label><input id="f_receive_date" type="date"></div>
<div class="fg"><label>原使用人</label><input id="f_previous_user"></div>
<div class="fg"><label>归还日期 / 变更日期</label><div style="display:flex;gap:6px"><input id="f_return_date" placeholder="归还日" style="width:50%"><input id="f_change_date" placeholder="变更日" style="width:50%"></div></div>
<div class="fg full"><label>配件</label><input id="f_accessories"></div>
<div class="fg full"><label>备注</label><textarea id="f_notes" rows="2"></textarea></div>
</div><div id="histBox" style="margin-top:14px;display:none"><b style="font-size:13px">流转历史</b><div id="aHist" style="margin-top:8px"></div></div></div>
<div class="mftr"><button class="btn" id="btnLabel" style="display:none;margin-right:auto" onclick="printLabel()">🏷 打印资产标签</button>
<button class="btn" onclick="cls('mAsset')">取消</button><button class="btn pri" onclick="saveAsset()">保存修改</button></div></div></div>

<div class="modal" id="mTr"><div class="box" style="max-width:440px"><div class="mhdr"><span>资产领用 / 交接 / 归还</span><button class="btn sm" onclick="cls('mTr')">✕</button></div>
<div class="mbdy"><input type="hidden" id="t_id"><div id="t_info" class="muted" style="margin-bottom:10px"></div>
<div class="fgrid" style="grid-template-columns:1fr">
<div class="fg"><label>操作类型</label><select id="t_act"><option>变更使用人</option><option>领用</option><option>归还入库</option><option>送修</option><option>报废</option></select></div>
<div class="fg"><label>新使用人（归还/报废留空）</label><input id="t_u"></div>
<div class="fg"><label>新部门</label><input id="t_d"></div>
<div class="fg"><label>新位置/楼层（可选）</label><input id="t_l"></div>
<div class="fg"><label>日期</label><input id="t_dt" type="date"></div>
<div class="fg"><label>备注</label><input id="t_n"></div>
</div></div><div class="mftr"><button class="btn" onclick="cls('mTr')">取消</button><button class="btn pri" onclick="doTr()">确认流转</button></div></div></div>

<div class="modal" id="mInv"><div class="box" style="max-width:440px"><div class="mhdr"><span>发起新盘点任务</span><button class="btn sm" onclick="cls('mInv')">✕</button></div>
<div class="mbdy"><div class="fgrid" style="grid-template-columns:1fr">
<div class="fg"><label>盘点任务名称 *</label><input id="inv_title" placeholder="例如：2026年Q4固定资产盘点"></div>
<div class="fg"><label>盘点模块范围</label><select id="inv_dom"><option value="">全部资产（IT + 行政）</option><option value="IT资产">仅 IT 资产</option><option value="行政资产">仅 行政资产</option></select></div>
<div class="fg"><label>指定部门（留空表示全部部门）</label><input id="inv_dept" placeholder="留空盘点所有部门"></div>
</div></div><div class="mftr"><button class="btn" onclick="cls('mInv')">取消</button><button class="btn pri" onclick="createInv()">创建盘点单</button></div></div></div>

<div class="modal" id="mRos"><div class="box" style="max-width:460px"><div class="mhdr"><span id="rTitle">编辑名单</span><button class="btn sm" onclick="cls('mRos')">✕</button></div>
<div class="mbdy"><input type="hidden" id="r_id"><div class="fgrid" style="grid-template-columns:1fr">
<div class="fg"><label>类别</label><select id="r_type"><option>特殊情况/报销设备</option><option>公司设备名单</option><option>自备电脑名单</option></select></div>
<div class="fg"><label>姓名 *</label><input id="r_name"></div><div class="fg"><label>设备/情况</label><input id="r_dev"></div>
<div class="fg"><label>型号</label><input id="r_mod"></div><div class="fg"><label>序列号</label><input id="r_sn"></div><div class="fg"><label>备注</label><input id="r_note"></div>
</div></div><div class="mftr"><button class="btn" onclick="cls('mRos')">取消</button><button class="btn pri" onclick="saveRoster()">保存</button></div></div></div>

<div class="modal" id="mPerm"><div class="box" style="max-width:440px"><div class="mhdr"><span id="pTitle">修改账号模块权限</span><button class="btn sm" onclick="cls('mPerm')">✕</button></div>
<div class="mbdy"><input type="hidden" id="p_uid">
<div class="fg" style="margin-bottom:12px"><label>权限角色</label><select id="p_role"><option value="admin">管理员（可编辑）</option><option value="viewer">只读查看员</option></select></div>
<div class="fg"><label>允许显示的模块（未勾选的模块登录时将自动隐藏）</label>
<div style="display:flex;flex-direction:column;gap:8px;padding:8px 0;font-size:13px">
  <label><input type="checkbox" class="ep_mod" value="dash"> 📊 总览仪表盘</label>
  <label><input type="checkbox" class="ep_mod" value="asset" onchange="syncAssetSubCbs('ep_mod',this)"> 📦 资产管理（折旧/盘点/流转/耗材/名单/交接单/日志）</label>
  <div style="display:flex;gap:16px;padding-left:24px;margin-top:-2px;color:#3f3f46">
    <label><input type="checkbox" class="ep_mod" value="asset_it" onchange="syncAssetParentCb('ep_mod')"> 💻 IT 资产管理</label>
    <label><input type="checkbox" class="ep_mod" value="asset_admin" onchange="syncAssetParentCb('ep_mod')"> 🏢 行政资产管理</label>
  </div>
  <label><input type="checkbox" class="ep_mod" value="net"> 🌐 IT网络运维（巡检/防火墙/AP/交换机/拓扑）</label>
  <label><input type="checkbox" class="ep_mod" value="renewals"> ⏰ 维保与续费预警</label>
  <label><input type="checkbox" class="ep_mod" value="door"> 🔑 门禁管理</label>
  <label><input type="checkbox" class="ep_mod" value="settings"> ⚙️ 账号与系统设置</label>
</div></div></div>
<div class="mftr"><button class="btn" onclick="cls('mPerm')">取消</button><button class="btn pri" onclick="saveUserPerm()">保存权限</button></div></div></div>


<div class="modal" id="mDelByTime"><div class="box" style="max-width:760px"><div class="mhdr"><span>🗑 按录入时间批量删除资产（先预览后删除）</span><button class="btn sm" onclick="cls('mDelByTime')">✕</button></div>
<div class="mbdy">
  <div class="muted" style="margin-bottom:10px">选择数据添加的时间段（北京时间），点击「查询匹配记录」核对无误后再确认删除，可取消勾选不想删的记录。</div>
  <div class="bar" style="margin-bottom:10px">
    <button type="button" class="btn sm" onclick="setDelTimePreset(10)">最近 10 分钟</button>
    <button type="button" class="btn sm" onclick="setDelTimePreset(60)">最近 1 小时</button>
    <button type="button" class="btn sm" onclick="setDelTimePreset(1440)">今天全部</button>
  </div>
  <div class="fgrid" style="grid-template-columns:140px 1fr 1fr auto;align-items:end;margin-bottom:12px">
    <div class="fg"><label>资产模块</label><select id="dt_dom"><option value="IT资产">IT资产</option><option value="行政资产">行政资产</option><option value="">全部有权限模块</option></select></div>
    <div class="fg"><label>开始时间（北京时间）</label><input id="dt_start" type="datetime-local"></div>
    <div class="fg"><label>结束时间（北京时间）</label><input id="dt_end" type="datetime-local"></div>
    <button type="button" class="btn pri" onclick="previewDelByTime()">查询匹配记录</button>
  </div>
  <div id="dt_summary" class="muted" style="margin-bottom:8px">请先选择时间段并点击「查询匹配记录」</div>
  <div class="twrap" style="max-height:320px;overflow-y:auto">
    <table><thead><tr><th style="width:36px"><input type="checkbox" id="dt_chkAll" checked onchange="document.querySelectorAll('.dt-rchk').forEach(c=>c.checked=this.checked);updDtCnt()"></th><th>录入时间（北京）</th><th>模块</th><th>资产编号</th><th>名称 / 型号</th><th>使用人</th></tr></thead>
    <tbody id="dt_tb"><tr><td colspan="6" class="muted" style="text-align:center;padding:20px">暂无查询结果</td></tr></tbody></table>
  </div>
</div>
<div class="mftr"><span id="dt_sel_lbl" class="muted" style="margin-right:auto">已勾选 0 条</span><button class="btn" onclick="cls('mDelByTime')">取消</button><button class="btn dan" id="dt_confirm_btn" onclick="execDelByTime()">确认批量删除</button></div></div></div>
<div class="modal" id="mResetPw"><div class="box" style="max-width:420px"><div class="mhdr"><span id="rpTitle">重置账号密码</span><button class="btn sm" onclick="cls('mResetPw')">✕</button></div>
<div class="mbdy"><input type="hidden" id="rp_uid">
<div class="fg" style="margin-bottom:12px"><label>新密码（至少 4 位）*</label><input id="rp_pw1" type="password" placeholder="请输入新密码"></div>
<div class="fg"><label>确认新密码 *</label><input id="rp_pw2" type="password" placeholder="请再次输入新密码" onkeydown="if(event.key==='Enter')saveResetPw()"></div>
</div>
<div class="mftr"><button class="btn" onclick="cls('mResetPw')">取消</button><button class="btn pri" onclick="saveResetPw()">保存新密码</button></div></div></div>

<div class="modal" id="mDoorCfg"><div class="box" style="max-width:520px"><div class="mhdr"><span>配置门禁设备只读抓取（支持自动续期）</span><button class="btn sm" onclick="cls('mDoorCfg')">✕</button></div>
<div class="mbdy"><div class="muted" style="margin-bottom:10px">填写门禁平台账号和密码后，Token 过期时系统会自动在后台只读续期，无需再手动复制 Token。</div>
<div class="fgrid" style="grid-template-columns:1fr 1fr">
<div class="fg full"><label>设备列表只读接口 URL *</label><input id="dc_url"></div>
<div class="fg"><label>门禁平台账号（自动续期）</label><input id="dc_user" placeholder="如 CZS1"></div>
<div class="fg"><label>门禁平台密码（自动续期）</label><input id="dc_pass" type="password" placeholder="输入登录密码"></div>
<div class="fg"><label>请求方法</label><select id="dc_method"><option value="GET">GET</option><option value="POST">POST</option></select></div>
<div class="fg"><label>client_id</label><input id="dc_cid"></div>
<div class="fg full"><label>当前缓存 Token（填了账号密码可留空自动获取）</label><input id="dc_auth" placeholder="留空将自动登录获取"></div>
<input type="hidden" id="dc_body" value="{}">
</div></div><div class="mftr"><button class="btn" onclick="cls('mDoorCfg')">取消</button><button class="btn pri" onclick="saveDoorCfg()">保存并立即检测</button></div></div></div>

<div class="modal" id="mRen"><div class="box" style="max-width:640px"><div class="mhdr"><span id="renTitle">新增维保/续费项目</span><button class="btn sm" onclick="cls('mRen')">✕</button></div>
<div class="mbdy"><input type="hidden" id="rn_id"><div class="fgrid">
<div class="fg full"><label>项目名称 *</label><input id="rn_title" placeholder="例如：华为防火墙 2 年高级威胁防护授权"></div>
<div class="fg"><label>分类</label><select id="rn_cat"><option>网络专线</option><option>安全与软件授权</option><option>设备质保维保</option><option>域名与证书</option><option>行政合同/租赁</option><option>其他</option></select></div>
<div class="fg"><label>供应商 / 运营商</label><input id="rn_vendor" placeholder="中国电信 / 华为 / 富士施乐"></div>
<div class="fg"><label>开始日期</label><input id="rn_start" type="date"></div>
<div class="fg"><label>到期日期 *</label><input id="rn_exp" type="date"></div>
<div class="fg"><label>提前预警天数（天）</label><input id="rn_rem" type="number" min="1" value="30"></div>
<div class="fg"><label>续费周期</label><select id="rn_cyc"><option>年付</option><option>两年付</option><option>季付</option><option>月付</option><option>一次性</option></select></div>
<div class="fg"><label>参考金额（元）</label><input id="rn_cost" type="number" step="0.01"></div>
<div class="fg"><label>状态</label><select id="rn_st"><option>生效中</option><option>已停用</option></select></div>
<div class="fg full"><label>对接人 / 联系方式</label><input id="rn_contact" placeholder="客户经理姓名与电话"></div>
<div class="fg full"><label>备注</label><textarea id="rn_notes" rows="2"></textarea></div>
</div></div><div class="mftr"><button class="btn" onclick="cls('mRen')">取消</button><button class="btn pri" onclick="saveRen()">保存</button></div></div></div>

<div class="modal" id="mMail"><div class="box" style="max-width:540px"><div class="mhdr"><span>到期自动邮件预警配置 (SMTP)</span><button class="btn sm" onclick="cls('mMail')">✕</button></div>
<div class="mbdy"><div class="muted" style="margin-bottom:10px">支持腾讯企业邮(smtp.exmail.qq.com:465)、网易企业邮(smtp.qiye.163.com:465)、飞书/QQ邮箱等。开启后每天定时自动扫描到期/临期项目发信提醒。</div>
<div class="fgrid">
<div class="fg full"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" id="mc_en"> <b>启用每日自动到期邮件提醒</b></label></div>
<div class="fg"><label>SMTP 服务器 *</label><input id="mc_host" placeholder="smtp.exmail.qq.com"></div>
<div class="fg"><label>端口 / SSL</label><div style="display:flex;gap:8px;align-items:center"><input id="mc_port" type="number" value="465" style="width:90px"><label style="font-weight:400"><input type="checkbox" id="mc_ssl" checked> SSL加密</label></div></div>
<div class="fg"><label>发件人邮箱 *</label><input id="mc_user" placeholder="it@company.com"></div>
<div class="fg"><label>邮箱密码 / 授权码 *</label><input id="mc_pass" type="password"></div>
<div class="fg full"><label>收件人邮箱（多个用英文逗号分隔）*</label><input id="mc_to" placeholder="admin@company.com, finance@company.com"></div>
<div class="fg"><label>每日自动巡检发信时间（点）</label><input id="mc_hr" type="number" min="0" max="23" value="9"></div>
<div class="fg full"><label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:500"><input type="checkbox" id="mc_wd"> 仅中国法定工作日发信（按国务院安排：跳过普通周末与法定假日，调休补班日正常发信）</label></div>
</div></div><div class="mftr"><button class="btn" style="margin-right:auto" onclick="testMail()">📤 发送测试邮件</button><button class="btn" onclick="cls('mMail')">取消</button><button class="btn pri" onclick="saveMailCfg()">保存配置</button></div></div></div>

<div class="modal" id="mSecVer"><div class="box" style="max-width:380px"><div class="mhdr"><span>🔒 安全验证 · 查看运维密码</span><button class="btn sm" onclick="cls('mSecVer')">✕</button></div>
<div class="mbdy"><div class="muted" style="margin-bottom:10px">查看或复制网络设备密码需要验证当前管理员密码（验证通过后 5 分钟内免重复输入）。</div>
<div class="fg"><label>管理员密码</label><input id="sv_pw" type="password" placeholder="请输入当前管理员密码" onkeydown="if(event.key==='Enter')submitSecVer()"></div>
<div id="sv_err" style="color:#dc2626;font-size:12px;margin-top:8px;min-height:16px"></div></div>
<div class="mftr"><button class="btn" onclick="cls('mSecVer')">取消</button><button class="btn pri" onclick="submitSecVer()">验证并继续</button></div></div></div>

<div id="mobMask" onclick="closeMobMenu()"></div>
<div class="toast" id="toast"></div>
<script>
const $=id=>document.getElementById(id), esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let curView='dash', curDomain='IT资产', anomalyFilter='', curAsset=null, assetCache={}, curInvTaskId=null;
const toast=m=>{const t=$('toast');t.textContent=m;t.style.display='block';setTimeout(()=>t.style.display='none',2400)};
const cls=id=>$(id).classList.remove('open');
const badge=s=>`<span class="badge ${s=='使用中'||s=='在库正常'||s=='正常折旧中'?'b-use':s=='闲置'||s=='未盘点'?'b-idle':s=='维修中'||s=='即将提足'||s=='信息不符'?'b-rep':'b-ret'}">${esc(s)}</span>`;
const fmt=n=>n==null||n===''?'-':Number(n).toLocaleString('zh-CN',{maximumFractionDigits:2});

async function api(url, opt={}){
  const r=await fetch(url, opt);
  if(r.status===401){ showLogin(); throw new Error('请先登录'); }
  const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.detail||'操作失败');
  return d;
}
function showLogin(){ $('loginScreen').style.display='flex'; $('appShell').classList.remove('show'); }
async function boot(){
  const me=await(await fetch('/api/auth/me')).json();
  if(!me.authenticated){ showLogin(); return; }
  $('loginScreen').style.display='none'; $('appShell').classList.add('show');
  $('curUserLbl').textContent=`${me.user.display_name||me.user.username} (${me.user.role==='admin'?'管理员':'只读'})`;
  $('dep_date').value=new Date().toISOString().slice(0,10);
  applyPerms(me.user);
}
async function doLogin(){
  $('lerr').textContent='';
  try{
    await api('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:$('lu').value,password:$('lp').value})});
    const SW_LIST=[
  {f:'B1',h:'B1F-POE',n:'B1 POE 交换机',tr:'eth-tr 1 (GE1/0/1, GE2/0/1)',ip:'10.0.120.3'},
  {f:'2F',h:'2F-SW-1',n:'2F 数据交换机-1',tr:'eth-tr 11 (GE1/0/6, GE2/0/6)',ip:'10.0.121.4'},
  {f:'2F',h:'2F-SW-2',n:'2F 数据交换机-2',tr:'eth-tr 12 (GE1/0/7, GE2/0/7)',ip:'10.0.121.5'},
  {f:'2F',h:'2F-POE',n:'2F POE 交换机',tr:'eth-tr 2 (GE1/0/2, GE2/0/2)',ip:'10.0.120.6'},
  {f:'3F',h:'3F-SW',n:'3F 数据交换机',tr:'eth-tr 13 (GE1/0/8, GE2/0/8)',ip:'10.0.121.7'},
  {f:'3F',h:'3F-POE',n:'3F POE 交换机',tr:'eth-tr 3 (GE1/0/3, GE2/0/3)',ip:'10.0.120.8'},
  {f:'4F',h:'CORP-4F-SW',n:'4F 数据交换机',tr:'eth-tr 14 (GE1/0/9, GE2/0/9)',ip:'10.0.121.9'},
  {f:'4F',h:'CORP-4F-POE',n:'4F POE 交换机',tr:'eth-tr 4 (GE1/0/4, GE2/0/4)',ip:'10.0.120.10'},
  {f:'5F',h:'5F-SW',n:'5F 数据交换机',tr:'eth-tr 15 (GE1/0/10, GE2/0/10)',ip:'10.0.121.11'},
  {f:'5F',h:'5F-POE',n:'5F POE 交换机',tr:'eth-tr 5 (GE1/0/5, GE2/0/5)',ip:'10.0.120.12'}
];
function renderSw(){
  const tb=$('swTb'); if(!tb||tb.innerHTML)return;
  tb.innerHTML=SW_LIST.map((s,i)=>`<tr><td><b>${s.f}</b></td><td><b>${s.h}</b> <span class="muted">${s.n}</span></td><td><code>${s.tr}</code></td><td><code>${s.ip}</code></td><td><span id="psw_${i}" class="badge b-idle">未检测</span></td><td><button class="btn sm" onclick="probeNet('${s.ip}',443,'psw_${i}')">测在线</button> <a class="btn sm" href="https://${s.ip}" target="_blank" rel="noopener noreferrer" style="text-decoration:none">Web ↗</a> <button class="btn sm" onclick="copyTxt('ssh admin@${s.ip}')">复制SSH</button></td></tr>`).join('');
}
let secUnlockUntil=0, pendingSecAction=null;
function requireSecAuth(cb){
  if(Date.now()<secUnlockUntil){ cb(); return; }
  pendingSecAction=cb;
  $('sv_pw').value=''; $('sv_err').textContent='';
  $('mSecVer').classList.add('open');
  setTimeout(()=>$('sv_pw').focus(), 50);
}
async function submitSecVer(){
  $('sv_err').textContent='';
  try{
    await api('/api/auth/verify-admin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('sv_pw').value})});
    secUnlockUntil=Date.now()+5*60*1000;
    cls('mSecVer');
    if(pendingSecAction){ const fn=pendingSecAction; pendingSecAction=null; fn(); }
  }catch(e){ $('sv_err').textContent=e.message||'管理员密码错误'; }
}
function togSec(btn){
  const td=btn.closest('tr').querySelector('.sec'); if(!td)return;
  const isHidden=td.textContent==='••••••••';
  if(!isHidden){ td.textContent='••••••••'; btn.textContent=btn.textContent.length===1?'显':'显示'; return; }
  requireSecAuth(()=>{ td.textContent=td.dataset.v; btn.textContent=btn.textContent.length===1?'隐':'隐藏'; });
}
function _doCopy(v){ navigator.clipboard?navigator.clipboard.writeText(v).then(()=>toast('已复制到剪贴板')):prompt('请手动复制：',v); }
function copyTxt(v){
  const isSecret=['CHANGE_ME_PASS','CHANGE_ME_PASS','CHANGE_ME_PASS','CHANGE_ME_PASS','CHANGE_ME_WIFI','CHANGE_ME_WIFI','CHANGE_ME_GUEST'].includes(v);
  if(isSecret) requireSecAuth(()=>_doCopy(v));
  else _doCopy(v);
}
async function probeNet(host,port,elId){
  const el=$(elId); if(el){el.textContent='检测中...';el.className='badge b-idle';}
  try{
    const r=await api(`/api/net/probe?host=${encodeURIComponent(host)}&port=${port}`);
    if(el){el.textContent=r.online?`在线 :${r.port} (${r.ms}ms)`:'不可达/离线';el.className=r.online?'badge b-use':'badge b-ret';}
  }catch(e){if(el){el.textContent='检测失败';el.className='badge b-ret';}}
}
function probeAllSw(){SW_LIST.forEach((s,i)=>probeNet(s.ip,443,'psw_'+i));}
async function runGroupCheck(scope='all', btn=null){
  if(btn) btn.disabled=true;
  if(scope==='all'||scope==='core') $('hcCoreTb').innerHTML='<tr><td colspan="4" class="muted" style="text-align:center;padding:14px">正在检测核心骨干与外网...</td></tr>';
  if(scope==='all'||scope==='sw') $('hcSwTb').innerHTML='<tr><td colspan="3" class="muted" style="text-align:center;padding:14px">正在检测 10 台接入交换机...</td></tr>';
  if(scope==='all'||scope==='prt') $('hcPrtTb').innerHTML='<tr><td colspan="4" class="muted" style="text-align:center;padding:14px">正在检测 5 台网络打印机...</td></tr>';
  try{
    const d=await api('/api/net/health-check');
    $('hcTime').textContent='最近巡检时间：'+d.checked_at;
    const on=d.items.filter(x=>x.online).length;
    $('hc_rate').textContent=`${on} / ${d.items.length}`;
    $('hc_rate_sub').textContent=on===d.items.length?'全部节点连通正常':`有 ${d.items.length-on} 个节点离线`;
    const core=d.items.filter(x=>x.group==='核心骨干'||x.group==='外网线路');
    const sw=d.items.filter(x=>x.group==='接入交换机');
    const prt=d.items.filter(x=>x.group==='网络打印机');
    if(scope==='all'||scope==='core') $('hcCoreTb').innerHTML=core.map(x=>`<tr><td>${esc(x.group)}</td><td><b>${esc(x.name)}</b></td><td><code>${esc(x.host)}</code></td><td>${x.online?`<span class="badge b-use">在线 :${x.port} (${x.ms}ms)</span>`:`<span class="badge b-ret">不可达/离线</span>`}</td></tr>`).join('');
    if(scope==='all'||scope==='sw') $('hcSwTb').innerHTML=sw.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td><code>${esc(x.host)}</code></td><td>${x.online?`<span class="badge b-use">在线 :${x.port} (${x.ms}ms)</span>`:`<span class="badge b-ret">不可达/离线</span>`}</td></tr>`).join('');
    if(scope==='all'||scope==='prt') $('hcPrtTb').innerHTML=prt.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td><code>${esc(x.host)}</code></td><td>${x.online?`<span class="badge b-use">在线 :${x.port} (${x.ms}ms)</span>`:`<span class="badge b-ret">不可达/离线</span>`}</td><td><a class="btn sm" href="http://${esc(x.host)}" target="_blank" rel="noopener noreferrer" style="text-decoration:none">Web ↗</a></td></tr>`).join('');
  }catch(e){toast('检测失败：'+e.message);}finally{if(btn)btn.disabled=false;}
}
async function runHealthOnly(){ return runGroupCheck('all', $('btnOnlyNet')); }
async function runSpeedOnly(){
  const b=$('btnOnlySpd'); if(b)b.disabled=true;
  $('hc_mbps').textContent='测速中...'; $('hc_mbs').textContent='正在通过国内高速节点实测（约3秒）';
  try{
    const s=await api('/api/net/speedtest');
    $('hc_ip').textContent=s.public_ip||'-';
    $('hc_node').textContent='测速节点：'+(s.node||'-');
    $('hc_mbps').textContent=s.ok?`${s.mbps} Mbps`:'测速失败';
    $('hc_mbs').textContent=s.ok?`约 ${s.mbs} MB/s（实测 ${s.bytes_mb}MB / ${s.sec}s）`:'节点暂不可达';
  }catch(e){$('hc_mbps').textContent='失败';toast(e.message);}finally{if(b)b.disabled=false;}
}
async function runFullCheck(){
  const b=$('btnRunAll'); if(b){b.disabled=true;b.textContent='⏳ 巡检与测速中...';}
  await Promise.all([runHealthOnly(), runSpeedOnly(), runApScan(), runDoorCheck()]);
  if(b){b.disabled=false;b.textContent='⚡ 一键全网巡检 + 测速';}
  toast('全网巡检与外网测速完成');
}
async function runApScan(){
  const b=$('btnOnlyAp'); if(b)b.disabled=true;
  if($('hc_ap'))$('hc_ap').textContent='扫描中...';
  if($('hcApList'))$('hcApList').innerHTML='正在并发扫描 10.0.30.2 ～ 254（约2秒）...';
  try{
    const d=await api('/api/net/ap-scan');
    if($('hc_ap'))$('hc_ap').textContent=`${d.online_count} / ${d.expected} 台`;
    if($('hc_ap_sub'))$('hc_ap_sub').textContent=d.online_count>=d.expected?'全部 AP 均在线':`实测在线 ${d.online_count} 台（若为0可能是AP静默丢弃TCP探测包）`;
    if($('hcApList'))$('hcApList').innerHTML=d.items.length?d.items.map(x=>`<span class="badge b-use" style="display:inline-block;font-weight:500">${esc(x.ip)} (${x.ms}ms)</span>`).join(''):'<span class="muted">未探测到 TCP 响应（华为瘦 AP 若禁用了 TCP RST，可到 AC Web 查看在线 AP 列表）</span>';
  }catch(e){if($('hc_ap'))$('hc_ap').textContent='扫描失败';}finally{if(b)b.disabled=false;}
}
const MOD_NAMES={dash:'仪表盘',asset:'资产管理',asset_it:'IT资产',asset_admin:'行政资产',net:'网络运维',renewals:'维保与续费预警',door:'门禁管理',guide:'IT行政指南',settings:'系统设置'};
let userCache={};
function hasAssetSub(sub){
  const ms=Array.isArray(curUserMods)?curUserMods:[];
  const hasExplicit=ms.includes('asset_it')||ms.includes('asset_admin');
  if(hasExplicit) return ms.includes(sub);
  return ms.includes('asset');
}
function syncAssetSubCbs(clsName, parentEl){
  document.querySelectorAll(`.${clsName}[value="asset_it"], .${clsName}[value="asset_admin"]`).forEach(c=>{ c.checked=parentEl.checked; });
}
function syncAssetParentCb(clsName){
  const itCb=document.querySelector(`.${clsName}[value="asset_it"]`);
  const admCb=document.querySelector(`.${clsName}[value="asset_admin"]`);
  const pCb=document.querySelector(`.${clsName}[value="asset"]`);
  if(pCb) pCb.checked = !!((itCb&&itCb.checked)||(admCb&&admCb.checked));
}
function syncDomainSelects(){
  const okIt=hasAssetSub('asset_it'), okAdm=hasAssetSub('asset_admin');
  ['f_asset_domain','b_dom','dep_dom','inv_dom'].forEach(id=>{
    const sel=$(id); if(!sel)return;
    Array.from(sel.options).forEach(opt=>{
      if(opt.value==='IT资产') opt.style.display=okIt?'':'none';
      if(opt.value==='行政资产') opt.style.display=okAdm?'':'none';
    });
  });
}
function applyPerms(u){
  const mods=(u.modules||'dash,asset,asset_it,asset_admin,net,renewals,door,settings').split(',').filter(Boolean);
  curUserMods=mods;
  const hasAsset=mods.includes('asset')||mods.includes('asset_it')||mods.includes('asset_admin');
  const has=m=>m==='asset'?hasAsset:mods.includes(m);
  const okIt=hasAssetSub('asset_it'), okAdm=hasAssetSub('asset_admin');
  document.querySelectorAll('[data-mod]').forEach(el=>{
    if(!has(el.dataset.mod)){ el.style.display='none'; }
    else if(el.id&&el.id.endsWith('SubNav')){ el.style.display='none'; }
    else { el.style.display=''; }
  });
  const btnIt=document.querySelector('button[data-v="it"]');
  const btnAdm=document.querySelector('button[data-v="admin"]');
  if(btnIt) btnIt.style.display=okIt?'':'none';
  if(btnAdm) btnAdm.style.display=okAdm?'':'none';
  syncDomainSelects();
  document.querySelectorAll('[data-mod-group]').forEach(el=>{
    const show=has(el.dataset.modGroup);
    el.style.display=show?'flex':'none';
    if(el.previousElementSibling && el.previousElementSibling.style && el.previousElementSibling.style.height==='1px'){
      el.previousElementSibling.style.display=show?'':'none';
    }
  });
  document.querySelectorAll('[data-mod-hdr]').forEach(sp=>{sp.parentElement.style.display=has(sp.dataset.modHdr)?'flex':'none';});
  if(has('dash')) go('dash');
  else if(okIt) go('it');
  else if(okAdm) go('admin');
  else if(has('asset')) go('dep');
  else if(has('net')) go('net_check');
  else if(has('renewals')) go('renewals');
  else if(has('door')) go('door');
  else if(has('guide')) go('guide');
  else if(has('settings')) go('settings');
}
function openPerm(uid){
  const u=userCache[uid]; if(!u)return;
  $('p_uid').value=uid; $('pTitle').textContent='修改模块权限 · '+u.username; $('p_role').value=u.role||'admin';
  const ms=(u.modules||'').split(',').filter(Boolean);
  const hasExplicit=ms.includes('asset_it')||ms.includes('asset_admin');
  document.querySelectorAll('.ep_mod').forEach(c=>{
    if(c.value==='asset_it'||c.value==='asset_admin'){
      c.checked = hasExplicit ? ms.includes(c.value) : ms.includes('asset');
    } else if(c.value==='asset'){
      c.checked = ms.includes('asset') || hasExplicit;
    } else {
      c.checked = ms.includes(c.value);
    }
  });
  $('mPerm').classList.add('open');
}
async function saveUserPerm(){
  const uid=$('p_uid').value, mods=[...document.querySelectorAll('.ep_mod:checked')].map(c=>c.value).join(',');
  if(!mods){toast('请至少勾选一个模块');return;}
  try{
    await api(`/api/users/${uid}/modules`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({role:$('p_role').value,modules:mods})});
    cls('mPerm'); toast('模块权限已更新，该账号刷新后生效'); loadUsers();
  }catch(e){toast(e.message);}
}
async function openDoorCfg(){
  const c=await api('/api/net/door-config');
  $('dc_url').value=c.api_url||'https://door.example.com/device/1/200/devices?state=0&communityId=YOUR_COMMUNITY_ID';
  $('dc_method').value=c.method||'GET';
  $('dc_cid').value=c.client_id||'YOUR_CLIENT_ID';
  $('dc_auth').value=c.auth_token||'';
  $('dc_body').value=c.body_json||'{}';
  $('dc_user').value=c.login_user||'';
  $('dc_pass').value=c.login_pass||'';
  $('mDoorCfg').classList.add('open');
}
async function saveDoorCfg(){
  try{
    await api('/api/net/door-config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({api_url:$('dc_url').value,method:$('dc_method').value,client_id:$('dc_cid').value,auth_token:$('dc_auth').value,body_json:$('dc_body').value,login_user:$('dc_user').value,login_pass:$('dc_pass').value})});
    cls('mDoorCfg'); toast('门禁配置已保存'); runDoorCheck();
  }catch(e){toast(e.message);}
}
async function runDoorCheck(){
  const b=$('btnOnlyDoor'); if(b)b.disabled=true;
  if($('hcDoorTb'))$('hcDoorTb').innerHTML='<tr><td colspan="4" class="muted" style="text-align:center;padding:14px">正在只读抓取门禁设备在线状态...</td></tr>';
  try{
    const d=await api('/api/net/door-status');
    if(!d.configured||!d.ok){
      if($('hcDoorSum'))$('hcDoorSum').textContent='';
      if($('hcDoorTb'))$('hcDoorTb').innerHTML=`<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">${esc(d.msg||'未配置或抓取失败')}</td></tr>`;
      return;
    }
    if($('hcDoorSum'))$('hcDoorSum').textContent=`在线 ${d.online} / ${d.total} 台（${d.checked_at}）`;
    if($('hcDoorTb'))$('hcDoorTb').innerHTML=d.items.length?d.items.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td class="muted">${esc(x.sn||'-')}</td><td>${esc(x.location||'-')}</td><td>${x.online?'<span class="badge b-use">在线</span>':`<span class="badge b-ret">${esc(x.raw_status)}</span>`}</td></tr>`).join(''):'<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">未解析到门禁列表</td></tr>';
  }catch(e){if($('hcDoorTb'))$('hcDoorTb').innerHTML=`<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">检测异常：${esc(e.message)}</td></tr>`;}finally{if(b)b.disabled=false;}
}
let renCache={};
async function loadRenewals(){
  const p=new URLSearchParams({q:$('ren_q').value,category:$('ren_cat').value,level:$('ren_lvl').value});
  const d=await api('/api/renewals?'+p), s=d.summary;
  $('renKpis').innerHTML=`
    <div class="card"><div class="muted">生效中维保/续费项</div><div class="kv">${s.active} 项</div></div>
    <div class="card"><div class="muted">已过期（需立即处理）</div><div class="kv" style="color:${s.expired?'#dc2626':'#111'}">${s.expired} 项</div></div>
    <div class="card"><div class="muted">即将到期预警</div><div class="kv">${s.soon} 项</div></div>
    <div class="card"><div class="muted">已登记续费总额</div><div class="kv">¥${fmt(s.total_cost)}</div></div>`;
  renCache={};
  $('renTb').innerHTML=d.items.map(x=>{renCache[x.id]=x;
    const dlTxt=x.days_left==null?'-':(x.days_left<0?`已过期 ${Math.abs(x.days_left)} 天`:`剩 ${x.days_left} 天`);
    const bCls=x.alert_level==='已过期'?'b-ret':x.alert_level==='即将到期'?'b-rep':x.alert_level==='正常'?'b-use':'b-idle';
    return `<tr ondblclick="openRenModal(${x.id})" style="cursor:pointer">
      <td><span class="badge ${bCls}">${esc(x.alert_level)}</span></td>
      <td><b>${esc(x.title)}</b></td><td>${esc(x.category)}</td><td>${esc(x.vendor||'-')}</td>
      <td><b>${esc(x.expire_date||'-')}</b></td><td style="font-weight:600">${dlTxt}</td>
      <td>${esc(x.cycle)} ${x.cost!=null?'· ¥'+fmt(x.cost):''}</td><td class="muted">${x.remind_days}天</td>
      <td class="muted">${esc(x.notes||'')}</td>
      <td class="act-col" onclick="event.stopPropagation()">
        <button class="btn sm pri" onclick="openRenModal(${x.id})">编辑</button>
        <button class="btn sm" onclick="extRen(${x.id})">续1年</button>
        <button class="btn sm dan" onclick="delRen(${x.id})">删</button>
      </td></tr>`;}).join('')||'<tr><td colspan="10" class="muted" style="text-align:center;padding:24px">暂无维保续费记录</td></tr>';
}
function openRenModal(id=null){
  const r=id?renCache[id]:{}; $('rn_id').value=id||''; $('renTitle').textContent=id?'编辑维保/续费项目':'新增维保/续费项目';
  $('rn_title').value=r.title||''; $('rn_cat').value=r.category||'网络专线'; $('rn_vendor').value=r.vendor||'';
  $('rn_start').value=r.start_date||''; $('rn_exp').value=r.expire_date||''; $('rn_rem').value=r.remind_days||30;
  $('rn_cyc').value=r.cycle||'年付'; $('rn_cost').value=r.cost??''; $('rn_st').value=r.status||'生效中';
  $('rn_contact').value=r.contact||''; $('rn_notes').value=r.notes||''; $('mRen').classList.add('open');
}
async function saveRen(){
  const id=$('rn_id').value, b={title:$('rn_title').value,category:$('rn_cat').value,vendor:$('rn_vendor').value,contact:$('rn_contact').value,start_date:$('rn_start').value,expire_date:$('rn_exp').value,remind_days:+$('rn_rem').value||30,cost:$('rn_cost').value===''?null:+$('rn_cost').value,cycle:$('rn_cyc').value,status:$('rn_st').value,notes:$('rn_notes').value};
  if(!b.title.trim()){toast('请填写项目名称');return;}
  await api(id?'/api/renewals/'+id:'/api/renewals',{method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
  cls('mRen'); toast('已保存'); loadRenewals();
}
async function extRen(id){if(!confirm('确认将该项目的到期日期顺延 1 年？'))return;const r=await api(`/api/renewals/${id}/extend`,{method:'POST'});toast('已续期至 '+r.expire_date);loadRenewals();}
async function delRen(id){if(!confirm('确认删除该记录？'))return;await api('/api/renewals/'+id,{method:'DELETE'});loadRenewals();}
async function openMailCfg(){
  try{
    const c=await api('/api/mail/config');
    $('mc_en').checked=!!c.enabled; $('mc_host').value=c.smtp_host||''; $('mc_port').value=c.smtp_port||465;
    $('mc_ssl').checked=c.use_ssl!==false; $('mc_user').value=c.smtp_user||''; $('mc_pass').value=c.smtp_pass||'';
    $('mc_to').value=c.to_emails||''; $('mc_hr').value=c.check_hour??9; if($('mc_wd'))$('mc_wd').checked=!!c.workday_only; $('mMail').classList.add('open');
  }catch(e){toast(e.message);}
}
function _mailPayload(){return {enabled:$('mc_en').checked,smtp_host:$('mc_host').value,smtp_port:+$('mc_port').value||465,use_ssl:$('mc_ssl').checked,smtp_user:$('mc_user').value,smtp_pass:$('mc_pass').value,to_emails:$('mc_to').value,check_hour:+$('mc_hr').value||9,workday_only:$('mc_wd')?$('mc_wd').checked:false};}
async function saveMailCfg(){try{await api('/api/mail/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(_mailPayload())});cls('mMail');toast('邮件预警配置已保存');}catch(e){toast(e.message);}}
async function testMail(){try{toast('正在发送测试邮件...');const r=await api('/api/mail/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(_mailPayload())});toast(r.msg);}catch(e){toast(e.message);}}
async function notifyRenNow(){try{toast('正在检查并发送预警邮件...');const r=await api('/api/renewals/notify-now',{method:'POST'});toast(r.msg);}catch(e){toast(e.message);}}
boot();
  }catch(e){ $('lerr').textContent=e.message; }
}
async function doLogout(){ await fetch('/api/auth/logout',{method:'POST'}); window.__ITAdmin_SHOW_LOGIN = true; showLogin(); }

const TITLES={consumables:'耗材库存管理',handover:'入离职交接单',audit:'备份与操作日志',guide:'IT行政指南',dash:'总览仪表盘',it:'IT 资产管理',admin:'行政资产管理',dep:'折旧计算报表',inv:'资产盘点管理',hist:'流转变更记录',roster:'特殊/自备设备名单',net_viz:'IT网络运维 · 可视化巡检大屏',net_check:'IT网络运维 · 一键巡检与测速',net_fw:'IT网络运维 · 防火墙与外网',net_ap:'IT网络运维 · AP与无线管理',net_sw:'IT网络运维 · 核心与接入交换机',net_vlan:'IT网络运维 · VLAN与子网规划',renewals:'维保与续费预警',door:'门禁管理',settings:'账号与系统设置'};
function go(v,keepF=false){
  const _vModMap={dash:'dash',it:'asset_it',admin:'asset_admin',dep:'asset',inv:'asset',hist:'asset',consumables:'asset',roster:'asset',handover:'asset',audit:'asset',net_viz:'net',net_check:'net',net_fw:'net',net_ap:'net',net_sw:'net',net_vlan:'net',renewals:'renewals',door:'door',guide:'guide',settings:'settings'};
  const _reqM=_vModMap[v];
  if(_reqM && Array.isArray(curUserMods)){
    const _ok = (_reqM==='asset_it'||_reqM==='asset_admin') ? hasAssetSub(_reqM)
              : (_reqM==='asset' ? (curUserMods.includes('asset')||curUserMods.includes('asset_it')||curUserMods.includes('asset_admin')) : curUserMods.includes(_reqM));
    if(!_ok){ toast('当前账号无此模块访问权限'); return; }
  }
  if(!keepF)anomalyFilter='';
  curView=v;
  document.querySelectorAll('.view').forEach(x=>x.classList.remove('act'));
  document.querySelectorAll('.nav button').forEach(b=>b.classList.toggle('act',b.dataset.v===v));
  $('vtitle').textContent=TITLES[v];const ab=$('assetTopBtns');if(ab)ab.style.display=['it','admin','dep','inv','hist','roster'].includes(v)?'flex':'none';
  if(v==='it'||v==='admin'){
    curDomain=v==='it'?'IT资产':'行政资产'; $('addDomLbl').textContent=curDomain;
    $('v-assets').classList.add('act'); loadFilters().then(loadAssets);
  } else {
    $('v-'+v).classList.add('act');
    if(v==='dash') loadDash();
    if(v==='dep') loadDep();
    if(v==='inv'){ backInvList(); loadInvTasks(); }
    if(v==='hist') loadHist();
    if(v==='roster') loadRoster();
    if(v==='door'){const f=$('doorFrame');if(f.src==='about:blank')f.src=(location.protocol==='https:'?'https://'+location.hostname+':8444/':'http://'+location.hostname+':8089/');} if(v==='net_sw') renderSw(); if(v==='renewals') loadRenewals(); if(v==='settings') loadUsers();
  }
}
document.querySelectorAll('.nav button').forEach(b=>b.onclick=()=>go(b.dataset.v));

let curUserMods=['dash','asset','net','renewals','door','settings'];
async function dashRefreshNet(ev){
  ev.stopPropagation(); toast('正在刷新全网状态...');
  await Promise.all([api('/api/net/health-check').catch(()=>null), api('/api/net/ap-scan').catch(()=>null)]);
  loadDash(); toast('网络状态已更新');
}
async function dashRefreshDoor(ev){
  ev.stopPropagation(); toast('正在刷新门禁在线状态...');
  await api('/api/net/door-status').catch(()=>null);
  loadDash(); toast('门禁状态已更新');
}
async function loadDash(){
  const d=await api('/api/dashboard/overview'), s=d.summary, rn=d.renewals||{}, nc=d.net_cache||{};
  const has=m=>curUserMods.includes(m);
  let cards='';
  if(has('asset')){
    cards+=`<div class="card" style="cursor:pointer" onclick="go(hasAssetSub('asset_it')?'it':'admin')"><div class="muted">📦 固定资产总览（点击管理）</div><div class="kv">${s.total_units} 台 <small style="font-size:13px;color:#64748b">(${s.total_records}条)</small></div><div class="muted">在用 ${s.in_use} · 闲置 ${s.idle} · 净值 ¥${fmt(s.total_net_value)}</div></div>`;
  }
  if(has('net')){
    const h=nc.health, ap=nc.ap, sp=nc.speed;
    const netMain=h?`${h.online} / ${h.total} 在线`:'待巡检';
    const netSub=[ap?`AP ${ap.online_count}/${ap.expected}`:'AP 61台', sp&&sp.ok?`${sp.mbps} Mbps`:'点右侧刷新'].join(' · ');
    cards+=`<div class="card" style="cursor:pointer" onclick="go('net_check')"><div style="display:flex;justify-content:space-between;align-items:center"><span class="muted">🌐 IT 网络与打印机</span><button class="btn sm" onclick="dashRefreshNet(event)">🔄 刷</button></div><div class="kv">${netMain}</div><div class="muted">${netSub}</div></div>`;
  }
  if(has('door')){
    const dr=nc.door;
    const dMain=dr&&dr.ok?`${dr.online} / ${dr.total} 在线`:'待检测';
    const dSub=dr&&dr.ok?`最近更新 ${dr.checked_at.slice(11,16)}`:'点击右侧刷按钮获取门禁状态';
    cards+=`<div class="card" style="cursor:pointer" onclick="go('door')"><div style="display:flex;justify-content:space-between;align-items:center"><span class="muted">🚪 门禁设备在线</span><button class="btn sm" onclick="dashRefreshDoor(event)">🔄 刷</button></div><div class="kv">${dMain}</div><div class="muted">${dSub}</div></div>`;
  }
  if(has('renewals')){
    const warnCnt=(rn.expired||0)+(rn.soon||0);
    const nextExp=(rn.upcoming&&rn.upcoming[0])?`最近到期：${rn.upcoming[0].expire_date}`:'暂无到期项';
    cards+=`<div class="card" style="cursor:pointer" onclick="go('renewals')"><div class="muted">⏰ 维保与续费预警</div><div class="kv" style="color:${rn.expired?'#dc2626':'#111'}">${warnCnt} 项预警</div><div class="muted">已过期 ${rn.expired||0} · 临期 ${rn.soon||0} · ${nextExp}</div></div>`;
  }
  $('kpis').innerHTML=cards;

  // 统一待办与异常提醒中心
  let al='';
  if(has('renewals') && ((rn.expired||0)>0 || (rn.soon||0)>0)){
    al+=`<div class="alert"><span>⏰ <b>维保续费提醒</b>：当前有 <b>${rn.expired||0}</b> 项已过期、<b>${rn.soon||0}</b> 项即将到期，请及时跟进续费。</span><button class="btn sm pri" onclick="go('renewals')">去处理续费</button></div>`;
  }
  if(has('net') && nc.health && nc.health.online < nc.health.total){
    const offs=nc.health.items.filter(x=>!x.online).map(x=>x.name).join('、');
    al+=`<div class="alert"><span>🌐 <b>网络/打印机离线告警</b>：${esc(offs)} 当前不可达。</span><button class="btn sm" onclick="go('net_check')">去排查</button></div>`;
  }
  if(has('door') && nc.door && nc.door.ok && nc.door.online < nc.door.total){
    al+=`<div class="alert"><span>🚪 <b>门禁离线告警</b>：有 <b>${nc.door.total - nc.door.online}</b> 台门禁当前处于离线状态。</span><button class="btn sm" onclick="go('net_check')">查看明细</button></div>`;
  }
  if(has('asset') && d.active_inv && d.active_inv.length){
    d.active_inv.forEach(t=>{
      al+=`<div class="alert"><span>✅ <b>进行中的盘点任务</b>：「${esc(t.title)}」已盘 <b>${t.checked} / ${t.total}</b> 台。</span><button class="btn sm" onclick="go('inv')">继续盘点</button></div>`;
    });
  }
  if(has('asset')){
    if(d.duplicates.length) al+=`<div class="alert"><span>⚠️ 发现 <b>${d.duplicates.length}</b> 组重复资产编号：${d.duplicates.map(x=>`${esc(x.asset_code)}(${x.cnt}条)`).join('、')}</span><button class="btn sm" onclick="anomalyFilter='dups';go('it',true)">去核对修正</button></div>`;
    if(d.bad_dates.length) al+=`<div class="alert"><span>⚠️ 日期疑似录入异常：${d.bad_dates.map(x=>`${esc(x.asset_code||x.name)}(${esc(x.issue_date)})`).join('、')}</span><button class="btn sm" onclick="anomalyFilter='bad_date';go('it',true)">去修正日期</button></div>`;
    if(d.missing_code) al+=`<div class="alert"><span>⚠️ 有 <b>${d.missing_code}</b> 条资产未填编号，建议补录。</span><button class="btn sm" onclick="anomalyFilter='missing_code';go('it',true)">去补录编号</button></div>`;
  }
  $('alerts').innerHTML=al;

  // 第 3 层：即将到期维保 Top 5 & 最近资产流转 Top 6
  if($('dashRenCard')) $('dashRenCard').style.display=has('renewals')?'block':'none';
  if($('dashHistCard')) $('dashHistCard').style.display=has('asset')?'block':'none';
  if($('dashRenTb')){
    const up=rn.upcoming||[];
    $('dashRenTb').innerHTML=up.length?up.map(x=>{
      const dl=x.days_left==null?'-':(x.days_left<0?`过期${Math.abs(x.days_left)}天`:`剩${x.days_left}天`);
      const bc=x.alert_level==='已过期'?'b-ret':x.alert_level==='即将到期'?'b-rep':'b-use';
      return `<tr><td><span class="badge ${bc}">${esc(x.alert_level)}</span></td><td><b>${esc(x.title)}</b></td><td>${esc(x.expire_date||'-')}</td><td><b>${dl}</b></td></tr>`;
    }).join(''):'<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">暂无维保续费项</td></tr>';
  }
  if($('dashHistTb')){
    const rh=d.recent_history||[];
    $('dashHistTb').innerHTML=rh.length?rh.map(h=>`<tr><td class="muted">${esc(h.action_date||'-')}</td><td><b>${esc(h.asset_code||'-')}</b></td><td>${esc(h.action)}</td><td class="muted">${esc(h.to_user||'-')} ${esc(h.notes||'')}</td></tr>`).join(''):'<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">暂无流转记录</td></tr>';
  }

  // 第 4 层：分类与部门分布图
  const mc=Math.max(1,...d.categories.map(x=>x.units));
  $('catBars').innerHTML=d.categories.map(c=>`<div class="brow"><div>${esc(c.category)}</div><div class="btrk"><div class="bfil" style="width:${Math.max(4,c.units/mc*100)}%"></div></div><div style="text-align:right">${c.units}台</div></div>`).join('');
  const md=Math.max(1,...d.departments.map(x=>x.records));
  $('deptBars').innerHTML=d.departments.map(x=>`<div class="brow"><div style="overflow:hidden;text-overflow:ellipsis">${esc(x.dept)}</div><div class="btrk"><div class="bfil" style="width:${Math.max(4,x.records/md*100)}%;background:#3f3f46"></div></div><div style="text-align:right">${x.records}条</div></div>`).join('');
}
async function loadFilters(){
  const f=await api('/api/filters?domain='+encodeURIComponent(curDomain));
  const fill=(id,arr,lbl)=>{const el=$(id),v=el.value;el.innerHTML=`<option value="">${lbl}</option>`+arr.map(x=>`<option>${esc(x)}</option>`).join('');el.value=v;};
  fill('fcat',f.categories,'全部分类'); fill('fdept',f.departments,'全部部门'); fill('fent',f.entities,'全部主体');
}
function toggleCodeSort(){
  const el=$('fsort'); if(!el)return;
  el.value = el.value==='code_asc' ? 'code_desc' : 'code_asc';
  loadAssets();
}
function sortAssetItems(items){
  const mode=($('fsort')&&$('fsort').value)||'default';
  const ic=$('codeSortIcon');
  if(ic) ic.textContent = mode==='code_asc'?'↑':(mode==='code_desc'?'↓':'⇅');
  if(mode==='default') return items;
  const arr=items.slice();
  const getDate=a=>(a.issue_date||a.receive_date||(a.created_at||'').slice(0,10)||'').trim();
  if(mode==='code_asc'||mode==='code_desc'){
    const dir=mode==='code_asc'?1:-1;
    arr.sort((a,b)=>{
      const ca=(a.asset_code||'').trim(), cb=(b.asset_code||'').trim();
      if(!ca && !cb) return 0;
      if(!ca) return 1;
      if(!cb) return -1;
      return ca.localeCompare(cb,'zh-CN',{numeric:true,sensitivity:'base'})*dir;
    });
  } else if(mode==='date_asc'||mode==='date_desc'){
    const dir=mode==='date_asc'?1:-1;
    arr.sort((a,b)=>{
      const da=getDate(a), db=getDate(b);
      if(!da && !db) return 0;
      if(!da) return 1;
      if(!db) return -1;
      return da.localeCompare(db)*dir;
    });
  }
  return arr;
}
async function loadAssets(){
  const p=new URLSearchParams({domain:anomalyFilter?'':curDomain,q:$('q').value,category:$('fcat').value,status:$('fst').value,department:$('fdept').value,entity:$('fent').value,anomaly:anomalyFilter});
  const d=await api('/api/assets?'+p);
  const items=sortAssetItems(d.items||[]);
  $('acnt').textContent=`${curDomain} 共 ${items.length} 条`;
  assetCache={};
  $('atb').innerHTML=items.map(a=>{assetCache[a.id]=a;return `<tr ondblclick="openEdit(${a.id})" style="cursor:pointer">
    <td onclick="event.stopPropagation()"><input type="checkbox" class="rchk" value="${a.id}" onchange="updBatch()"></td>
    <td>${badge(a.status)}</td><td><b>${esc(a.asset_code||'未编号')}</b></td><td>${esc(a.category)}</td>
    <td><b>${esc(a.brand)}</b> ${esc(a.name)}</td><td>${esc(a.model||'-')}</td><td class="muted">${esc(a.serial_number||'-')}</td>
    <td>${a.quantity}</td><td>${fmt(a.price)}</td><td style="color:#111111;font-weight:600">${a.price?fmt(a.dep.net_value):'-'}</td>
    <td>${esc(a.current_user||'-')}</td><td>${esc([a.department,a.location].filter(Boolean).join('·')||'-')}</td>
    <td class="act-col" onclick="event.stopPropagation()">
      <button class="btn sm pri" onclick="openEdit(${a.id})">编辑</button>
      <button class="btn sm" onclick="openTr(${a.id})">流转</button>
      <button class="btn sm dan" onclick="delA(${a.id})">删</button>
    </td></tr>`;}).join('')||`<tr><td colspan="13" class="muted" style="text-align:center;padding:28px">当前「${curDomain}」模块暂无记录，可点击右上角新增或从另一模块批量转移过来</td></tr>`;
  $('chkAll').checked=false; updBatch();
}
function resetF(){anomalyFilter='';['q','fcat','fst','fdept','fent'].forEach(i=>$(i).value='');if($('fsort'))$('fsort').value='default';loadAssets();}
function toggleAll(el){document.querySelectorAll('.rchk').forEach(c=>c.checked=el.checked);updBatch();}
function updBatch(){const n=document.querySelectorAll('.rchk:checked').length;$('batchBar').style.display=n?'flex':'none';$('selCnt').textContent=`已选 ${n} 条`;}
async function applyBatch(isDel){
  const ids=[...document.querySelectorAll('.rchk:checked')].map(c=>+c.value); if(!ids.length)return;
  if(isDel && !confirm(`确认删除选中的 ${ids.length} 条资产？`))return;
  try{
    await api('/api/assets/batch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ids,asset_domain:$('b_dom').value||null,status:$('b_st').value||null,department:$('b_dept').value||null,depreciation_years:$('b_yr').value?+$('b_yr').value:null,delete:isDel})});
    toast(isDel?'已批量删除':'批量修改完成'); loadAssets();
  }catch(e){toast(e.message);}
}

const AFIELDS=['asset_domain','asset_code','entity','category','status','brand','name','model','serial_number','quantity','channel','price','issue_date','current_user','department','location','receive_date','accessories','notes','return_date','change_date','previous_user','depreciation_years','residual_rate'];
const PRESET_CATS={
  'IT资产':['电脑','显示器','主机/服务器','平板电脑','打印机','机房设备','展屏设备','电视','软件资产'],
  '行政资产':['办公家具','行政电器','门禁/安防','会议/电视设备','其他行政资产']
};
const PRESET_BRANDS=['联想','ThinkPad','戴尔','惠普','苹果','华为','华硕','小米','宏碁','微软','罗技','三星','AOC','明基','佳能','爱普生','TP-LINK','H3C'];
const PRESET_FLOORS=['B2','B1','1','2','3','4','5'];
function localToday(){const d=new Date();return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,10);}
function normDate(v){if(!v)return '';const s=String(v).trim().replace(/[./]/g,'-');return /^\d{4}-\d{1,2}-\d{1,2}$/.test(s)?s.split('-').map((x,i)=>i?x.padStart(2,'0'):x).join('-'):'';}
function setComboField(fid,opts,val,emptyLabel='请选择'){
  const sel=$(fid+'_sel'), inp=$(fid); if(!sel||!inp)return;
  const uniq=[...new Set((opts||[]).filter(Boolean))];
  const v=(val??'').trim();
  let html=(emptyLabel!==null?`<option value="">${esc(emptyLabel)}</option>`:'')+uniq.map(o=>`<option value="${esc(o)}">${esc(o)}</option>`).join('')+'<option value="__custom__">✎ 手动输入...</option>';
  sel.innerHTML=html;
  if(!v){
    sel.value=emptyLabel!==null?'':(uniq[0]||'__custom__');
    inp.value=sel.value==='__custom__'?'':sel.value;
    inp.style.display=sel.value==='__custom__'?'block':'none';
  }else if(uniq.includes(v)){
    sel.value=v; inp.value=v; inp.style.display='none';
  }else{
    sel.value='__custom__'; inp.value=v; inp.style.display='block';
  }
}
function onComboSel(fid,isCat=false){
  const sel=$(fid+'_sel'), inp=$(fid); if(!sel||!inp)return;
  if(sel.value==='__custom__'){
    inp.style.display='block';
    if(inp.dataset.fromSel==='1') inp.value='';
    inp.dataset.fromSel='0';
    inp.focus();
  }else{
    inp.value=sel.value; inp.dataset.fromSel='1'; inp.style.display='none';
  }
  if(isCat && !$('f_id').value){
    const c=inp.value.trim();
    const y5=['主机/服务器','主机 服务器','机房设备','展屏设备','会议/电视设备','电视','办公家具','行政电器','门禁/安防','其他行政资产'];
    $('f_depreciation_years').value=(y5.includes(c)||$('f_asset_domain').value==='行政资产')?5:3;
  }
}
async function loadModalOpts(dom,curCat,curBrand,curLoc){
  let dbCats=[], dbBrands=[];
  try{
    const f=await api('/api/filters?domain='+encodeURIComponent(dom));
    dbCats=f.categories||[]; dbBrands=f.brands||[];
  }catch(e){}
  const cats=[...new Set([...dbCats,...(PRESET_CATS[dom]||[])])];
  const brands=[...new Set([...PRESET_BRANDS,...dbBrands])];
  setComboField('f_category',cats,curCat,null);
  setComboField('f_brand',brands,curBrand,'请选择品牌（可选）');
  setComboField('f_location',PRESET_FLOORS,curLoc,'请选择楼层（可选）');
}
async function syncCatOpts(){
  const dom=$('f_asset_domain').value;
  if(!$('f_id').value)$('f_depreciation_years').value=dom==='行政资产'?5:3;
  const defCat=dom==='行政资产'?'办公家具':'电脑';
  await loadModalOpts(dom, !$('f_id').value?defCat:$('f_category').value, $('f_brand').value, $('f_location').value);
}
async function openAdd(dom=null){
  curAsset=null; $('mTitle').textContent='新增资产'; $('f_id').value=''; $('histBox').style.display='none'; $('btnLabel').style.display='none';
  AFIELDS.forEach(k=>$('f_'+k).value='');
  const d=dom||(curView==='admin'?'行政资产':'IT资产');
  $('f_asset_domain').value=d;
  $('f_entity').value='示例公司';
  const defCat=d==='行政资产'?'办公家具':'电脑';
  $('f_status').value='使用中'; $('f_quantity').value=1; $('f_depreciation_years').value=d==='行政资产'?5:3; $('f_residual_rate').value=5;
  const today=localToday(); $('f_issue_date').value=today; $('f_receive_date').value=today;
  await loadModalOpts(d,defCat,'','');
  $('mAsset').classList.add('open');
}
async function openEdit(id){
  const d=await api('/api/assets/'+id), a=d.asset; curAsset=a;
  $('mTitle').textContent=`编辑资产 · ${a.asset_code||'未编号'}`; $('f_id').value=a.id;
  AFIELDS.forEach(k=>$('f_'+k).value=a[k]??'');
  $('f_issue_date').value=normDate(a.issue_date);
  $('f_receive_date').value=normDate(a.receive_date);
  await loadModalOpts(a.asset_domain||'IT资产',a.category||'',a.brand||'',a.location||'');
  $('btnLabel').style.display='inline-flex'; $('histBox').style.display='block';
  $('aHist').innerHTML=d.history.length?d.history.map(h=>`<div class="tl"><b>${esc(h.action)}</b> · ${esc(h.action_date)} (${esc(h.operator||'')})<br>${esc(h.from_user||'资产库')} → <b>${esc(h.to_user)}</b> ${esc(h.to_department||'')} <span class="muted">${esc(h.notes||'')}</span></div>`).join(''):'<div class="muted">暂无流转记录</div>';
  $('mAsset').classList.add('open');
}
async function genCode(){const d=await api(`/api/next-code?category=${encodeURIComponent($('f_category').value)}&domain=${encodeURIComponent($('f_asset_domain').value)}`);$('f_asset_code').value=d.code;}
async function saveAsset(){
  const id=$('f_id').value, body={}; AFIELDS.forEach(k=>body[k]=$('f_'+k).value);
  body.quantity=+$('f_quantity').value||1; body.price=$('f_price').value===''?null:+$('f_price').value;
  body.depreciation_years=+$('f_depreciation_years').value||3; body.residual_rate=+$('f_residual_rate').value||5;
  if(!body.name.trim()){toast('请填写资产名称');return;}
  try{
    await api(id?'/api/assets/'+id:'/api/assets',{method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    cls('mAsset'); toast('已保存');
    if(curView==='dep') loadDep(); else if(curView==='it'||curView==='admin') loadAssets(); else loadDash();
  }catch(e){toast(e.message);}
}
function openTr(id){const a=assetCache[id];$('t_id').value=id;$('t_info').textContent=`${a.asset_code||'未编号'} · ${a.brand} ${a.name}（当前：${a.current_user||'闲置'}）`;['t_u','t_d','t_l','t_n'].forEach(i=>$(i).value='');$('t_dt').value=new Date().toISOString().slice(0,10);$('mTr').classList.add('open');}
async function doTr(){try{await api('/api/assets/'+$('t_id').value+'/transfer',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:$('t_act').value,to_user:$('t_u').value,to_department:$('t_d').value,to_location:$('t_l').value,action_date:$('t_dt').value,notes:$('t_n').value})});cls('mTr');toast('流转成功');loadAssets();}catch(e){toast(e.message);}}
async function delA(id){if(!confirm('确认删除？'))return;try{await api('/api/assets/'+id,{method:'DELETE'});toast('已删除');loadAssets();}catch(e){toast(e.message);}}
async function exportXiaobiao(idsArg=null){
  const ids = Array.isArray(idsArg) ? idsArg : [...document.querySelectorAll('.rchk:checked')].map(c=>+c.value);
  if(!ids.length){ toast('请先勾选需要打印标签的资产'); return; }
  try{
    const res = await fetch('/api/assets/label-export', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({ids})
    });
    if(res.status===401){ showLogin(); return; }
    if(!res.ok) throw new Error('HTTP '+res.status);
    const blob = await res.blob();
    const fn = ids.length===1 ? 'temp.xlsx' : `小标打印_资产数据源_${ids.length}条.xlsx`;
    const u = URL.createObjectURL(blob), a = document.createElement('a');
    a.href=u; a.download=fn; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(u), 5000);
    toast(`已导出 ${ids.length} 条小标数据源（Sheet1），请在小标打印中点击「绑定数据源」导入`);
  }catch(e){ toast('导出失败：'+e.message); }
}
function openLabelPrintWindow(list){
  if(!list || !list.length){ toast('没有可打印的资产'); return; }
  const logoEl = document.querySelector('#loginScreen img');
  const logoSrc = logoEl ? logoEl.getAttribute('src') : '';
  const idsJson = JSON.stringify(list.map(x=>x.id).filter(Boolean));
  const cardsHtml = list.map(a=>{
    let ent = a.entity || '示例科技有限公司';
    if(ent==='示例公司' || ent==='示例公司') ent = '示例科技有限公司';
    const spec = (a.model && a.brand && a.model.toLowerCase().startsWith(a.brand.toLowerCase())) ? a.model : ([a.brand, a.model].filter(Boolean).join(' ') || '-');
    return `<div class="lbl-page">
      <div class="lbl-head">${logoSrc ? `<img src="${logoSrc}" alt="ITAdmin Hub">` : '<b>ITAdmin Hub</b>'}</div>
      <table class="lbl-tbl">
        <tr><th colspan="2" class="lbl-title">固资设备标签</th></tr>
        <tr><td class="lbl-k">企业名称</td><td class="lbl-v" style="line-height:1.35">${ent==='示例科技有限公司'?'示例公司<br>科技有限公司':esc(ent)}</td></tr>
        <tr><td class="lbl-k">资产编码</td><td class="lbl-v lbl-1l"><span><b>${esc(a.asset_code||'未编号')}</b></span></td></tr>
        <tr><td class="lbl-k">资产名称</td><td class="lbl-v lbl-1l"><span>${esc(a.name||a.category||'-')}</span></td></tr>
        <tr><td class="lbl-k">规格型号</td><td class="lbl-v">${esc(spec)}</td></tr>
        <tr><td class="lbl-k">序列号</td><td class="lbl-v lbl-1l"><span>${esc(a.serial_number||'-')}</span></td></tr>
      </table>
    </div>`;
  }).join('');

  const w = window.open('','_blank','width=520,height=680');
  if(!w){ toast('浏览器拦截了弹窗，请允许本站弹出窗口'); return; }
  w.document.write(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>固资设备标签打印（共${list.length}张）</title><style>
    *{box-sizing:border-box}
    body{font-family:"SimHei","Microsoft YaHei","PingFang SC",sans-serif;margin:0;padding:14px;background:#f4f4f5;color:#000}
    .toolbar{background:#fff;border:1px solid #d4d4d8;border-radius:10px;padding:10px 12px;margin-bottom:14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
    .toolbar select,.toolbar button{padding:6px 10px;border-radius:7px;border:1px solid #d4d4d8;font-size:13px;cursor:pointer;background:#fff}
    .toolbar button.pri{background:#111;color:#fff;border-color:#111;font-weight:600}
    .lbl-wrap{display:flex;flex-direction:column;align-items:center;gap:14px}
    .lbl-page{width:50mm;height:80mm;background:#fff;padding:4mm 1.5mm 3mm;box-shadow:0 2px 10px rgba(0,0,0,.12);display:flex;flex-direction:column;justify-content:flex-start;page-break-after:always;break-after:page}
    .lbl-page:last-child{page-break-after:auto;break-after:auto}
    .lbl-head{padding:1mm 0 3mm 1mm}
    .lbl-head img{height:8.5mm;width:auto;display:block}
    .lbl-tbl{width:100%;border-collapse:collapse;border:1.5px solid #000;table-layout:fixed}
    .lbl-tbl th,.lbl-tbl td{border:1px solid #000;padding:2.4mm 0.8mm;text-align:center;vertical-align:middle;line-height:1.25;font-size:7.2pt}
    .lbl-title{font-size:11.5pt!important;font-weight:700;letter-spacing:.5px;padding:2.2mm 1mm!important}
    .lbl-k{width:26%;font-weight:600;white-space:nowrap;font-size:7pt!important;padding:2.4mm 0.5mm!important}
    .lbl-v{width:74%;font-size:7pt!important;word-break:break-word;letter-spacing:-0.15px}
    .lbl-1l{white-space:nowrap;overflow:hidden}
    .lbl-1l>span{display:inline-block;white-space:nowrap;transform-origin:center center}
    @page{size:50mm 80mm;margin:0}
    @media print{
      body{background:#fff;padding:0;margin:0}
      .toolbar{display:none!important}
      .lbl-wrap{gap:0;display:block}
      .lbl-page{box-shadow:none;margin:0}
    }
  </style><style id="dynPageSize"></style></head><body>
  <div class="toolbar">
    <select id="szSel" onchange="setSz(this.value)">
      <option value="50,80" selected>标签尺寸：50×80mm（竖版 · 小标默认）</option>
      <option value="40,70">标签尺寸：40×70mm（竖版）</option>
      <option value="40,60">标签尺寸：40×60mm（竖版）</option>
      <option value="70,40">标签尺寸：70×40mm（横版）</option>
    </select>
    <button class="pri" onclick="window.print()">🖨️ 直接打印（选 M221）</button>
    <button onclick="window.opener&&window.opener.exportXiaobiao(${idsJson})">📤 导出小标数据源 (.xlsx)</button>
  </div>
  <div class="lbl-wrap">${cardsHtml}</div>
  <script>
    function fitSingleLines(){
      document.querySelectorAll('.lbl-1l').forEach(td=>{
        const sp=td.querySelector('span'); if(!sp)return;
        sp.style.fontSize='';
        const avail=td.clientWidth-4;
        let fs=7.0;
        while(avail>0 && sp.scrollWidth>avail && fs>4.8){
          fs=+(fs-0.3).toFixed(1);
          sp.style.fontSize=fs+'pt';
        }
      });
    }
    function setSz(v){
      const [w,h]=v.split(',');
      document.getElementById('dynPageSize').textContent='@page{size:'+w+'mm '+h+'mm;margin:0}.lbl-page{width:'+w+'mm;height:'+h+'mm;}';
      setTimeout(fitSingleLines, 30);
    }
    window.addEventListener('load', fitSingleLines);
    setTimeout(fitSingleLines, 60);
  <\/script></body></html>`);
  w.document.close();
}
function printLabel(){
  if(!curAsset) return;
  openLabelPrintWindow([curAsset]);
}
function printBatchLabels(){
  const ids=[...document.querySelectorAll('.rchk:checked')].map(c=>+c.value);
  if(!ids.length){ toast('请先勾选需要打印标签的资产'); return; }
  const list=ids.map(id=>assetCache[id]).filter(Boolean);
  openLabelPrintWindow(list);
}

async function loadDep(){
  const p=new URLSearchParams({domain:$('dep_dom').value,q:$('dep_q').value,as_of:$('dep_date').value});
  const d=await api('/api/depreciation?'+p), s=d.summary;
  $('depKpis').innerHTML=`
    <div class="card"><div class="muted">统计资产数</div><div class="kv">${s.count} 条</div></div>
    <div class="card"><div class="muted">资产原值合计</div><div class="kv">¥${fmt(s.orig)}</div></div>
    <div class="card"><div class="muted">累计折旧合计</div><div class="kv" style="color:#52525b">¥${fmt(s.acc)}</div></div>
    <div class="card"><div class="muted">当前净值合计（月提 ¥${fmt(s.monthly)}）</div><div class="kv" style="color:#111111">¥${fmt(s.net)}</div></div>`;
  $('deptb').innerHTML=d.items.map(a=>{const x=a.dep;return `<tr>
    <td>${esc(a.asset_domain)}</td><td><b>${esc(a.asset_code||'-')}</b></td><td>${esc(a.category)}</td>
    <td>${esc(a.brand)} ${esc(a.name)}</td><td>${esc(x.start_date||'-')}</td><td>¥${fmt(a.price)}</td>
    <td>${x.years}年 / ${x.residual_rate}%</td><td>${x.months_used}/${x.months_total}月</td>
    <td>¥${fmt(x.monthly_dep)}</td><td style="color:#52525b">¥${fmt(x.accumulated_dep)}</td>
    <td style="color:#111111;font-weight:700">¥${fmt(x.net_value)}</td><td>${badge(x.dep_status)}</td>
    <td class="act-col"><button class="btn sm" onclick="openEdit(${a.id})">调参数</button></td></tr>`;}).join('');
}
function exportDep(){location=`/api/depreciation/export?domain=${encodeURIComponent($('dep_dom').value)}&as_of=${encodeURIComponent($('dep_date').value)}`;}

async function loadInvTasks(){
  const d=await api('/api/inventory/tasks');
  $('invTasksTb').innerHTML=d.items.map(t=>{const s=t.stats;return `<tr>
    <td><b>${esc(t.title)}</b></td><td>${esc(t.scope_domain||'全部模块')} ${esc(t.scope_department||'全部部门')}</td>
    <td>${badge(t.status==='已完成'?'在库正常':'未盘点')} <span class="muted">${esc(t.status)}</span></td>
    <td><b>${s.checked}</b> / ${s.total} (${s.total?Math.round(s.checked/s.total*100):0}%)</td>
    <td>正常 ${s.ok_cnt} · 盘亏 <b style="color:#dc2626">${s.loss_cnt}</b> · 异常 ${s.warn_cnt}</td>
    <td class="muted">${esc(t.created_at)}</td>
    <td class="act-col"><button class="btn sm pri" onclick="openInvTask(${t.id})">进入盘点</button> <button class="btn sm dan" onclick="delInvTask(${t.id})">删</button></td></tr>`;}).join('')||'<tr><td colspan="7" class="muted" style="text-align:center;padding:24px">暂无盘点任务，点击右上角「+ 发起新盘点任务」开始盘点</td></tr>';
}
function openInvModal(){$('inv_title').value=`${new Date().toISOString().slice(0,7)} 资产盘点`;$('inv_dom').value='';$('inv_dept').value='';$('mInv').classList.add('open');}
async function createInv(){
  try{
    const r=await api('/api/inventory/tasks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:$('inv_title').value,scope_domain:$('inv_dom').value,scope_department:$('inv_dept').value})});
    cls('mInv'); toast(`盘点单已生成，共纳入 ${r.count} 条资产`); openInvTask(r.id);
  }catch(e){toast(e.message);}
}
function backInvList(){$('invListCard').style.display='block';$('invDetailCard').style.display='none';curInvTaskId=null;loadInvTasks();}
async function openInvTask(tid){curInvTaskId=tid;$('invListCard').style.display='none';$('invDetailCard').style.display='block';loadInvItems();}
async function loadInvItems(){
  const p=new URLSearchParams({q:$('invQ').value,status:$('invFilterSt').value});
  const d=await api(`/api/inventory/tasks/${curInvTaskId}/items?`+p);
  $('invTitle').textContent=d.task.title+`（${d.task.status}）`;
  $('btnFinishInv').style.display=d.task.status==='已完成'?'none':'inline-flex';
  const all=await api(`/api/inventory/tasks/${curInvTaskId}/items`);
  const tot=all.items.length, chk=all.items.filter(x=>x.check_status!=='未盘点').length;
  $('invProgTxt').textContent=`已盘 ${chk} / ${tot}（${tot?Math.round(chk/tot*100):0}%）`;
  $('invPfill').style.width=(tot?chk/tot*100:0)+'%';
  $('invItemsTb').innerHTML=d.items.map(x=>`<tr>
    <td>${badge(x.check_status)}</td><td>${esc(x.asset_domain)}</td><td><b>${esc(x.asset_code||'-')}</b></td>
    <td>${esc(x.name)} <span class="muted">${esc(x.model||'')}</span></td><td class="muted">${esc(x.serial_number||'-')}</td>
    <td>${esc(x.expected_user||'-')} <span class="muted">${esc(x.expected_department||'')}</span></td><td>${esc(x.expected_location||'-')}</td>
    <td class="muted">${esc(x.actual_note||'')}</td>
    <td class="act-col">
      <button class="btn sm suc" onclick="markInv(${x.id},'在库正常')">正常</button>
      <button class="btn sm warn" onclick="markInv(${x.id},'信息不符',true)">异常</button>
      <button class="btn sm dan" onclick="markInv(${x.id},'盘亏',true)">盘亏</button>
    </td></tr>`).join('');
}
async function markInv(iid, st, askNote=false){
  let note=''; if(askNote){ note=prompt(`请输入「${st}」说明（可选）：`)??''; }
  try{ await api(`/api/inventory/items/${iid}/check`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({check_status:st,actual_note:note})}); loadInvItems(); }catch(e){toast(e.message);}
}
async function doScan(){
  const kw=$('scanInput').value.trim(); if(!kw)return;
  try{ const r=await api(`/api/inventory/tasks/${curInvTaskId}/scan`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({keyword:kw})}); $('scanInput').value=''; toast(`✅ 已核销：${r.item.asset_code} ${r.item.name}`); loadInvItems(); }catch(e){toast('❌ '+e.message);}
}
async function finishInv(){if(!confirm('确认结束并归档本次盘点任务？'))return;await api(`/api/inventory/tasks/${curInvTaskId}/finish`,{method:'POST'});toast('盘点已归档');loadInvItems();}
async function delInvTask(tid){if(!confirm('确认删除该盘点任务？'))return;await api('/api/inventory/tasks/'+tid,{method:'DELETE'});loadInvTasks();}
function exportInv(){location=`/api/inventory/tasks/${curInvTaskId}/export`;}

async function loadHist(){const d=await api('/api/history?q='+encodeURIComponent($('hq').value));$('htb').innerHTML=d.items.map(h=>`<tr><td>${esc(h.action_date)}</td><td><b>${esc(h.asset_code||'-')}</b></td><td>${esc(h.asset_name||'-')}</td><td>${esc(h.action)}</td><td>${esc(h.from_user||'-')}</td><td>${esc(h.to_user)} <span class="muted">${esc(h.to_department||'')}</span></td><td class="muted">${esc(h.operator||'')}</td><td class="muted">${esc(h.notes||'')}</td></tr>`).join('');}
let rosCache={};
async function loadRoster(){const d=await api('/api/roster?'+new URLSearchParams({q:$('rq').value,rtype:$('rtype').value}));rosCache={};$('rtb').innerHTML=d.items.map(r=>{rosCache[r.id]=r;return `<tr><td><span class="badge b-idle">${esc(r.roster_type)}</span></td><td><b>${esc(r.person_name)}</b></td><td>${esc(r.device_info||'-')}</td><td>${esc(r.model_detail||'-')}</td><td class="muted">${esc(r.serial_number||'-')}</td><td class="muted">${esc(r.notes||'')}</td><td class="act-col"><button class="btn sm pri" onclick="openRoster(${r.id})">编辑</button> <button class="btn sm dan" onclick="delRos(${r.id})">删</button></td></tr>`;}).join('');}
function openRoster(id=null){$('r_id').value=id||'';const r=id?rosCache[id]:{};$('r_type').value=r.roster_type||'特殊情况/报销设备';$('r_name').value=r.person_name||'';$('r_dev').value=r.device_info||'';$('r_mod').value=r.model_detail||'';$('r_sn').value=r.serial_number||'';$('r_note').value=r.notes||'';$('mRos').classList.add('open');}
async function saveRoster(){const id=$('r_id').value,b={roster_type:$('r_type').value,person_name:$('r_name').value,device_info:$('r_dev').value,model_detail:$('r_mod').value,serial_number:$('r_sn').value,notes:$('r_note').value};await api(id?'/api/roster/'+id:'/api/roster',{method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});cls('mRos');loadRoster();}
async function delRos(id){if(!confirm('确认删除？'))return;await api('/api/roster/'+id,{method:'DELETE'});loadRoster();}
async function dlRosterTemplate(){
  try {
    const res = await fetch('/api/roster/template');
    if (res.status === 401) { showLogin(); return; }
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const blob = await res.blob();
    const fn = 'ITAdmin_特殊自备名单导入模板.xlsx';
    const u = URL.createObjectURL(blob), a = document.createElement('a');
    a.href = u; a.download = fn; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 5000);
    toast('已开始下载：' + fn);
  } catch (e) {
    toast('导出模板失败：' + e.message);
  }
}
async function impRosterXlsx(el){
  if (!el.files[0]) return;
  const fd = new FormData();
  fd.append('file', el.files[0]);
  fd.append('clear', confirm('是否清空现有特殊/自备名单并全量覆盖导入？（点「取消」则为追加导入）') ? 'true' : 'false');
  try {
    const r = await api('/api/roster/import', { method: 'POST', body: fd });
    toast(`导入完成：共导入 ${r.imported} 条名单记录`);
    el.value = '';
    loadRoster();
  } catch (e) {
    toast('导入失败：' + e.message);
    el.value = '';
  }
}
async function loadUsers(){try{const d=await api('/api/users');userCache={};$('utb').innerHTML=d.items.map(u=>{userCache[u.id]=u;const ml=(u.modules||'').split(',').filter(Boolean).map(m=>MOD_NAMES[m]||m).join(' · ');return `<tr><td>${u.id}</td><td><b>${esc(u.username)}</b></td><td>${esc(u.display_name)}</td><td>${u.role==='admin'?'管理员':'只读查看员'}</td><td class="muted">${esc(ml)}</td><td class="muted">${esc(u.created_at)}</td><td><button class="btn sm" onclick="openPerm(${u.id})">改权限</button> <button class="btn sm" onclick="openResetPw(${u.id})">改密码</button> <button class="btn sm dan" onclick="delUser(${u.id})">删</button></td></tr>`;}).join('');}catch(e){$('utb').innerHTML='<tr><td colspan="7" class="muted">仅管理员可管理账号</td></tr>';}}
async function changePw(){try{await api('/api/auth/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({old_password:$('pw_old').value,new_password:$('pw_new').value})});$('pw_old').value='';$('pw_new').value='';toast('密码已修改');}catch(e){toast(e.message);}}
async function addUser(){try{await api('/api/users',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:$('nu_user').value,display_name:$('nu_name').value,password:$('nu_pass').value,role:$('nu_role').value,modules:[...document.querySelectorAll('.nu_mod:checked')].map(c=>c.value).join(',')})});['nu_user','nu_name','nu_pass'].forEach(i=>$(i).value='');toast('账号已创建');loadUsers();}catch(e){toast(e.message);}}
function openResetPw(uid){
  const u=userCache[uid]; if(!u)return;
  $('rp_uid').value=uid;
  $('rpTitle').textContent=`重置账号密码 · ${u.username}${u.display_name?'（'+u.display_name+'）':''}`;
  $('rp_pw1').value=''; $('rp_pw2').value='';
  $('mResetPw').classList.add('open');
  setTimeout(()=>$('rp_pw1').focus(), 50);
}
async function saveResetPw(){
  const uid=$('rp_uid').value, p1=$('rp_pw1').value, p2=$('rp_pw2').value;
  if(p1.length<4){ toast('新密码至少 4 位'); return; }
  if(p1!==p2){ toast('两次输入的密码不一致'); return; }
  try{
    await api(`/api/users/${uid}/password`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({new_password:p1})});
    cls('mResetPw'); toast('账号密码已修改');
  }catch(e){ toast(e.message); }
}
async function delUser(id){if(!confirm('确认删除该账号？'))return;try{await api('/api/users/'+id,{method:'DELETE'});loadUsers();}catch(e){toast(e.message);}}

function _fmtDtLocal(d){
  const pad=n=>String(n).padStart(2,'0');
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function setDelTimePreset(mins){
  const now=new Date(), end=new Date(now.getTime()+60*1000);
  let start;
  if(mins>=1440){ start=new Date(now.getFullYear(),now.getMonth(),now.getDate(),0,0,0); }
  else { start=new Date(now.getTime()-mins*60*1000); }
  $('dt_start').value=_fmtDtLocal(start);
  $('dt_end').value=_fmtDtLocal(end);
  previewDelByTime();
}
function openDelByTime(){
  const sel=$('dt_dom');
  if(sel){
    const okIt=hasAssetSub('asset_it'), okAdm=hasAssetSub('asset_admin');
    Array.from(sel.options).forEach(o=>{
      if(o.value==='IT资产') o.style.display=okIt?'':'none';
      if(o.value==='行政资产') o.style.display=okAdm?'':'none';
    });
    sel.value=curDomain||(okIt?'IT资产':'行政资产');
  }
  $('mDelByTime').classList.add('open');
  setDelTimePreset(60);
}
function updDtCnt(){
  const n=document.querySelectorAll('.dt-rchk:checked').length;
  if($('dt_sel_lbl')) $('dt_sel_lbl').textContent=`已勾选 ${n} 条待删除`;
}
async function previewDelByTime(){
  const p=new URLSearchParams({domain:$('dt_dom').value,start:$('dt_start').value,end:$('dt_end').value});
  try{
    const d=await api('/api/assets/by-time-preview?'+p);
    $('dt_summary').textContent=`该时间段内共匹配到 ${d.count} 条记录（默认全选，可手动取消勾选保留）：`;
    $('dt_chkAll').checked=true;
    $('dt_tb').innerHTML=d.items.length?d.items.map(x=>`<tr>
      <td><input type="checkbox" class="dt-rchk" value="${x.id}" checked onchange="updDtCnt()"></td>
      <td style="font-family:monospace;font-size:12px">${esc(x.created_at_cn)}</td>
      <td>${esc(x.asset_domain)}</td>
      <td><b>${esc(x.asset_code||'未编号')}</b></td>
      <td>${esc(x.brand)} ${esc(x.name)} <span class="muted">${esc(x.model||'')}</span></td>
      <td>${esc(x.current_user||'-')}</td>
    </tr>`).join(''):'<tr><td colspan="6" class="muted" style="text-align:center;padding:20px">该时间段内没有新增的资产记录</td></tr>';
    updDtCnt();
  }catch(e){ toast(e.message); }
}
async function execDelByTime(){
  const ids=[...document.querySelectorAll('.dt-rchk:checked')].map(c=>+c.value);
  if(!ids.length){ toast('请先勾选需要删除的记录'); return; }
  if(!confirm(`确认永久删除选中的 ${ids.length} 条资产记录吗？删除后无法撤销（可从每日备份恢复）。`)) return;
  try{
    const r=await api('/api/assets/delete-by-time',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ids})});
    cls('mDelByTime');
    toast(`已按时间批量删除 ${r.deleted} 条资产`);
    loadAssets();
  }catch(e){ toast('删除失败：'+e.message); }
}
async function dlAssetTemplate(){
  const dom = curDomain || 'IT资产';
  try {
    const res = await fetch('/api/assets/template?domain=' + encodeURIComponent(dom));
    if (res.status === 401) { showLogin(); return; }
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const blob = await res.blob();
    const fn = `ITAdmin_${dom}导入模板.xlsx`;
    const u = URL.createObjectURL(blob), a = document.createElement('a');
    a.href = u; a.download = fn; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 5000);
    toast('已开始下载：' + fn);
  } catch (e) {
    toast('导出模板失败：' + e.message);
  }
}
async function impXlsx(el){if(!el.files[0])return;const fd=new FormData();fd.append('file',el.files[0]);fd.append('clear',confirm('【注意】是否清空当前账号权限下的原有资产并覆盖导入？（点「取消」为安全追加导入，点「确定」仅覆盖您有权限的模块，不影响其他模块）')?'true':'false');try{const r=await api('/api/import',{method:'POST',body:fd});alert(`导入完成：资产 ${r.imported_assets} 条，流转 ${r.imported_history} 条，名单 ${r.imported_roster} 条`);el.value='';applyPerms(me.user);}catch(e){toast(e.message);}}
const SW_LIST=[
  {f:'B1',h:'B1F-POE',n:'B1 POE 交换机',tr:'eth-tr 1 (GE1/0/1, GE2/0/1)',ip:'10.0.120.3'},
  {f:'2F',h:'2F-SW-1',n:'2F 数据交换机-1',tr:'eth-tr 11 (GE1/0/6, GE2/0/6)',ip:'10.0.121.4'},
  {f:'2F',h:'2F-SW-2',n:'2F 数据交换机-2',tr:'eth-tr 12 (GE1/0/7, GE2/0/7)',ip:'10.0.121.5'},
  {f:'2F',h:'2F-POE',n:'2F POE 交换机',tr:'eth-tr 2 (GE1/0/2, GE2/0/2)',ip:'10.0.120.6'},
  {f:'3F',h:'3F-SW',n:'3F 数据交换机',tr:'eth-tr 13 (GE1/0/8, GE2/0/8)',ip:'10.0.121.7'},
  {f:'3F',h:'3F-POE',n:'3F POE 交换机',tr:'eth-tr 3 (GE1/0/3, GE2/0/3)',ip:'10.0.120.8'},
  {f:'4F',h:'CORP-4F-SW',n:'4F 数据交换机',tr:'eth-tr 14 (GE1/0/9, GE2/0/9)',ip:'10.0.121.9'},
  {f:'4F',h:'CORP-4F-POE',n:'4F POE 交换机',tr:'eth-tr 4 (GE1/0/4, GE2/0/4)',ip:'10.0.120.10'},
  {f:'5F',h:'5F-SW',n:'5F 数据交换机',tr:'eth-tr 15 (GE1/0/10, GE2/0/10)',ip:'10.0.121.11'},
  {f:'5F',h:'5F-POE',n:'5F POE 交换机',tr:'eth-tr 5 (GE1/0/5, GE2/0/5)',ip:'10.0.120.12'}
];
function renderSw(){
  const tb=$('swTb'); if(!tb||tb.innerHTML)return;
  tb.innerHTML=SW_LIST.map((s,i)=>`<tr><td><b>${s.f}</b></td><td><b>${s.h}</b> <span class="muted">${s.n}</span></td><td><code>${s.tr}</code></td><td><code>${s.ip}</code></td><td><span id="psw_${i}" class="badge b-idle">未检测</span></td><td><button class="btn sm" onclick="probeNet('${s.ip}',443,'psw_${i}')">测在线</button> <a class="btn sm" href="https://${s.ip}" target="_blank" rel="noopener noreferrer" style="text-decoration:none">Web ↗</a> <button class="btn sm" onclick="copyTxt('ssh admin@${s.ip}')">复制SSH</button></td></tr>`).join('');
}
function togSec(btn){const td=btn.closest('tr').querySelector('.sec');if(!td)return;const show=td.textContent==='••••••••';td.textContent=show?td.dataset.v:'••••••••';btn.textContent=show?'隐藏':'显示';}
function copyTxt(v){navigator.clipboard?navigator.clipboard.writeText(v).then(()=>toast('已复制到剪贴板')):prompt('请手动复制：',v);}
async function probeNet(host,port,elId){
  const el=$(elId); if(el){el.textContent='检测中...';el.className='badge b-idle';}
  try{
    const r=await api(`/api/net/probe?host=${encodeURIComponent(host)}&port=${port}`);
    if(el){el.textContent=r.online?`在线 :${r.port} (${r.ms}ms)`:'不可达/离线';el.className=r.online?'badge b-use':'badge b-ret';}
  }catch(e){if(el){el.textContent='检测失败';el.className='badge b-ret';}}
}
function probeAllSw(){SW_LIST.forEach((s,i)=>probeNet(s.ip,443,'psw_'+i));}
async function runGroupCheck(scope='all', btn=null){
  if(btn) btn.disabled=true;
  if(scope==='all'||scope==='core') $('hcCoreTb').innerHTML='<tr><td colspan="4" class="muted" style="text-align:center;padding:14px">正在检测核心骨干与外网...</td></tr>';
  if(scope==='all'||scope==='sw') $('hcSwTb').innerHTML='<tr><td colspan="3" class="muted" style="text-align:center;padding:14px">正在检测 10 台接入交换机...</td></tr>';
  if(scope==='all'||scope==='prt') $('hcPrtTb').innerHTML='<tr><td colspan="4" class="muted" style="text-align:center;padding:14px">正在检测 5 台网络打印机...</td></tr>';
  try{
    const d=await api('/api/net/health-check');
    $('hcTime').textContent='最近巡检时间：'+d.checked_at;
    const on=d.items.filter(x=>x.online).length;
    $('hc_rate').textContent=`${on} / ${d.items.length}`;
    $('hc_rate_sub').textContent=on===d.items.length?'全部节点连通正常':`有 ${d.items.length-on} 个节点离线`;
    const core=d.items.filter(x=>x.group==='核心骨干'||x.group==='外网线路');
    const sw=d.items.filter(x=>x.group==='接入交换机');
    const prt=d.items.filter(x=>x.group==='网络打印机');
    if(scope==='all'||scope==='core') $('hcCoreTb').innerHTML=core.map(x=>`<tr><td>${esc(x.group)}</td><td><b>${esc(x.name)}</b></td><td><code>${esc(x.host)}</code></td><td>${x.online?`<span class="badge b-use">在线 :${x.port} (${x.ms}ms)</span>`:`<span class="badge b-ret">不可达/离线</span>`}</td></tr>`).join('');
    if(scope==='all'||scope==='sw') $('hcSwTb').innerHTML=sw.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td><code>${esc(x.host)}</code></td><td>${x.online?`<span class="badge b-use">在线 :${x.port} (${x.ms}ms)</span>`:`<span class="badge b-ret">不可达/离线</span>`}</td></tr>`).join('');
    if(scope==='all'||scope==='prt') $('hcPrtTb').innerHTML=prt.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td><code>${esc(x.host)}</code></td><td>${x.online?`<span class="badge b-use">在线 :${x.port} (${x.ms}ms)</span>`:`<span class="badge b-ret">不可达/离线</span>`}</td><td><a class="btn sm" href="http://${esc(x.host)}" target="_blank" rel="noopener noreferrer" style="text-decoration:none">Web ↗</a></td></tr>`).join('');
  }catch(e){toast('检测失败：'+e.message);}finally{if(btn)btn.disabled=false;}
}
async function runHealthOnly(){ return runGroupCheck('all', $('btnOnlyNet')); }
async function runSpeedOnly(){
  const b=$('btnOnlySpd'); if(b)b.disabled=true;
  $('hc_mbps').textContent='测速中...'; $('hc_mbs').textContent='正在通过国内高速节点实测（约3秒）';
  try{
    const s=await api('/api/net/speedtest');
    $('hc_ip').textContent=s.public_ip||'-';
    $('hc_node').textContent='测速节点：'+(s.node||'-');
    $('hc_mbps').textContent=s.ok?`${s.mbps} Mbps`:'测速失败';
    $('hc_mbs').textContent=s.ok?`约 ${s.mbs} MB/s（实测 ${s.bytes_mb}MB / ${s.sec}s）`:'节点暂不可达';
  }catch(e){$('hc_mbps').textContent='失败';toast(e.message);}finally{if(b)b.disabled=false;}
}
async function runFullCheck(){
  const b=$('btnRunAll'); if(b){b.disabled=true;b.textContent='⏳ 巡检与测速中...';}
  await Promise.all([runHealthOnly(), runSpeedOnly(), runApScan(), runDoorCheck()]);
  if(b){b.disabled=false;b.textContent='⚡ 一键全网巡检 + 测速';}
  toast('全网巡检与外网测速完成');
}
async function runApScan(){
  const b=$('btnOnlyAp'); if(b)b.disabled=true;
  if($('hc_ap'))$('hc_ap').textContent='扫描中...';
  if($('hcApList'))$('hcApList').innerHTML='正在并发扫描 10.0.30.2 ～ 254（约2秒）...';
  try{
    const d=await api('/api/net/ap-scan');
    if($('hc_ap'))$('hc_ap').textContent=`${d.online_count} / ${d.expected} 台`;
    if($('hc_ap_sub'))$('hc_ap_sub').textContent=d.online_count>=d.expected?'全部 AP 均在线':`实测在线 ${d.online_count} 台（若为0可能是AP静默丢弃TCP探测包）`;
    if($('hcApList'))$('hcApList').innerHTML=d.items.length?d.items.map(x=>`<span class="badge b-use" style="display:inline-block;font-weight:500">${esc(x.ip)} (${x.ms}ms)</span>`).join(''):'<span class="muted">未探测到 TCP 响应（华为瘦 AP 若禁用了 TCP RST，可到 AC Web 查看在线 AP 列表）</span>';
  }catch(e){if($('hc_ap'))$('hc_ap').textContent='扫描失败';}finally{if(b)b.disabled=false;}
}
const MOD_NAMES={dash:'仪表盘',asset:'资产管理',asset_it:'IT资产',asset_admin:'行政资产',net:'网络运维',renewals:'维保与续费预警',door:'门禁管理',guide:'IT行政指南',settings:'系统设置'};
let userCache={};
function hasAssetSub(sub){
  const ms=Array.isArray(curUserMods)?curUserMods:[];
  const hasExplicit=ms.includes('asset_it')||ms.includes('asset_admin');
  if(hasExplicit) return ms.includes(sub);
  return ms.includes('asset');
}
function syncAssetSubCbs(clsName, parentEl){
  document.querySelectorAll(`.${clsName}[value="asset_it"], .${clsName}[value="asset_admin"]`).forEach(c=>{ c.checked=parentEl.checked; });
}
function syncAssetParentCb(clsName){
  const itCb=document.querySelector(`.${clsName}[value="asset_it"]`);
  const admCb=document.querySelector(`.${clsName}[value="asset_admin"]`);
  const pCb=document.querySelector(`.${clsName}[value="asset"]`);
  if(pCb) pCb.checked = !!((itCb&&itCb.checked)||(admCb&&admCb.checked));
}
function syncDomainSelects(){
  const okIt=hasAssetSub('asset_it'), okAdm=hasAssetSub('asset_admin');
  ['f_asset_domain','b_dom','dep_dom','inv_dom'].forEach(id=>{
    const sel=$(id); if(!sel)return;
    Array.from(sel.options).forEach(opt=>{
      if(opt.value==='IT资产') opt.style.display=okIt?'':'none';
      if(opt.value==='行政资产') opt.style.display=okAdm?'':'none';
    });
  });
}
function applyPerms(u){
  const mods=(u.modules||'dash,asset,asset_it,asset_admin,net,renewals,door,settings').split(',').filter(Boolean);
  curUserMods=mods;
  const hasAsset=mods.includes('asset')||mods.includes('asset_it')||mods.includes('asset_admin');
  const has=m=>m==='asset'?hasAsset:mods.includes(m);
  const okIt=hasAssetSub('asset_it'), okAdm=hasAssetSub('asset_admin');
  document.querySelectorAll('[data-mod]').forEach(el=>{
    if(!has(el.dataset.mod)){ el.style.display='none'; }
    else if(el.id&&el.id.endsWith('SubNav')){ el.style.display='none'; }
    else { el.style.display=''; }
  });
  const btnIt=document.querySelector('button[data-v="it"]');
  const btnAdm=document.querySelector('button[data-v="admin"]');
  if(btnIt) btnIt.style.display=okIt?'':'none';
  if(btnAdm) btnAdm.style.display=okAdm?'':'none';
  syncDomainSelects();
  document.querySelectorAll('[data-mod-group]').forEach(el=>{
    const show=has(el.dataset.modGroup);
    el.style.display=show?'flex':'none';
    if(el.previousElementSibling && el.previousElementSibling.style && el.previousElementSibling.style.height==='1px'){
      el.previousElementSibling.style.display=show?'':'none';
    }
  });
  document.querySelectorAll('[data-mod-hdr]').forEach(sp=>{sp.parentElement.style.display=has(sp.dataset.modHdr)?'flex':'none';});
  if(has('dash')) go('dash');
  else if(okIt) go('it');
  else if(okAdm) go('admin');
  else if(has('asset')) go('dep');
  else if(has('net')) go('net_check');
  else if(has('renewals')) go('renewals');
  else if(has('door')) go('door');
  else if(has('guide')) go('guide');
  else if(has('settings')) go('settings');
}
function openPerm(uid){
  const u=userCache[uid]; if(!u)return;
  $('p_uid').value=uid; $('pTitle').textContent='修改模块权限 · '+u.username; $('p_role').value=u.role||'admin';
  const ms=(u.modules||'').split(',').filter(Boolean);
  const hasExplicit=ms.includes('asset_it')||ms.includes('asset_admin');
  document.querySelectorAll('.ep_mod').forEach(c=>{
    if(c.value==='asset_it'||c.value==='asset_admin'){
      c.checked = hasExplicit ? ms.includes(c.value) : ms.includes('asset');
    } else if(c.value==='asset'){
      c.checked = ms.includes('asset') || hasExplicit;
    } else {
      c.checked = ms.includes(c.value);
    }
  });
  $('mPerm').classList.add('open');
}
async function saveUserPerm(){
  const uid=$('p_uid').value, mods=[...document.querySelectorAll('.ep_mod:checked')].map(c=>c.value).join(',');
  if(!mods){toast('请至少勾选一个模块');return;}
  try{
    await api(`/api/users/${uid}/modules`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({role:$('p_role').value,modules:mods})});
    cls('mPerm'); toast('模块权限已更新，该账号刷新后生效'); loadUsers();
  }catch(e){toast(e.message);}
}
async function openDoorCfg(){
  const c=await api('/api/net/door-config');
  $('dc_url').value=c.api_url||'https://door.example.com/device/1/200/devices?state=0&communityId=YOUR_COMMUNITY_ID';
  $('dc_method').value=c.method||'GET';
  $('dc_cid').value=c.client_id||'YOUR_CLIENT_ID';
  $('dc_auth').value=c.auth_token||'';
  $('dc_body').value=c.body_json||'{}';
  $('dc_user').value=c.login_user||'';
  $('dc_pass').value=c.login_pass||'';
  $('mDoorCfg').classList.add('open');
}
async function saveDoorCfg(){
  try{
    await api('/api/net/door-config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({api_url:$('dc_url').value,method:$('dc_method').value,client_id:$('dc_cid').value,auth_token:$('dc_auth').value,body_json:$('dc_body').value,login_user:$('dc_user').value,login_pass:$('dc_pass').value})});
    cls('mDoorCfg'); toast('门禁配置已保存'); runDoorCheck();
  }catch(e){toast(e.message);}
}
async function runDoorCheck(){
  const b=$('btnOnlyDoor'); if(b)b.disabled=true;
  if($('hcDoorTb'))$('hcDoorTb').innerHTML='<tr><td colspan="4" class="muted" style="text-align:center;padding:14px">正在只读抓取门禁设备在线状态...</td></tr>';
  try{
    const d=await api('/api/net/door-status');
    if(!d.configured||!d.ok){
      if($('hcDoorSum'))$('hcDoorSum').textContent='';
      if($('hcDoorTb'))$('hcDoorTb').innerHTML=`<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">${esc(d.msg||'未配置或抓取失败')}</td></tr>`;
      return;
    }
    if($('hcDoorSum'))$('hcDoorSum').textContent=`在线 ${d.online} / ${d.total} 台（${d.checked_at}）`;
    if($('hcDoorTb'))$('hcDoorTb').innerHTML=d.items.length?d.items.map(x=>`<tr><td><b>${esc(x.name)}</b></td><td class="muted">${esc(x.sn||'-')}</td><td>${esc(x.location||'-')}</td><td>${x.online?'<span class="badge b-use">在线</span>':`<span class="badge b-ret">${esc(x.raw_status)}</span>`}</td></tr>`).join(''):'<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">未解析到门禁列表</td></tr>';
  }catch(e){if($('hcDoorTb'))$('hcDoorTb').innerHTML=`<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">检测异常：${esc(e.message)}</td></tr>`;}finally{if(b)b.disabled=false;}
}
let renCache={};
async function loadRenewals(){
  const p=new URLSearchParams({q:$('ren_q').value,category:$('ren_cat').value,level:$('ren_lvl').value});
  const d=await api('/api/renewals?'+p), s=d.summary;
  $('renKpis').innerHTML=`
    <div class="card"><div class="muted">生效中维保/续费项</div><div class="kv">${s.active} 项</div></div>
    <div class="card"><div class="muted">已过期（需立即处理）</div><div class="kv" style="color:${s.expired?'#dc2626':'#111'}">${s.expired} 项</div></div>
    <div class="card"><div class="muted">即将到期预警</div><div class="kv">${s.soon} 项</div></div>
    <div class="card"><div class="muted">已登记续费总额</div><div class="kv">¥${fmt(s.total_cost)}</div></div>`;
  renCache={};
  $('renTb').innerHTML=d.items.map(x=>{renCache[x.id]=x;
    const dlTxt=x.days_left==null?'-':(x.days_left<0?`已过期 ${Math.abs(x.days_left)} 天`:`剩 ${x.days_left} 天`);
    const bCls=x.alert_level==='已过期'?'b-ret':x.alert_level==='即将到期'?'b-rep':x.alert_level==='正常'?'b-use':'b-idle';
    return `<tr ondblclick="openRenModal(${x.id})" style="cursor:pointer">
      <td><span class="badge ${bCls}">${esc(x.alert_level)}</span></td>
      <td><b>${esc(x.title)}</b></td><td>${esc(x.category)}</td><td>${esc(x.vendor||'-')}</td>
      <td><b>${esc(x.expire_date||'-')}</b></td><td style="font-weight:600">${dlTxt}</td>
      <td>${esc(x.cycle)} ${x.cost!=null?'· ¥'+fmt(x.cost):''}</td><td class="muted">${x.remind_days}天</td>
      <td class="muted">${esc(x.notes||'')}</td>
      <td class="act-col" onclick="event.stopPropagation()">
        <button class="btn sm pri" onclick="openRenModal(${x.id})">编辑</button>
        <button class="btn sm" onclick="extRen(${x.id})">续1年</button>
        <button class="btn sm dan" onclick="delRen(${x.id})">删</button>
      </td></tr>`;}).join('')||'<tr><td colspan="10" class="muted" style="text-align:center;padding:24px">暂无维保续费记录</td></tr>';
}
function openRenModal(id=null){
  const r=id?renCache[id]:{}; $('rn_id').value=id||''; $('renTitle').textContent=id?'编辑维保/续费项目':'新增维保/续费项目';
  $('rn_title').value=r.title||''; $('rn_cat').value=r.category||'网络专线'; $('rn_vendor').value=r.vendor||'';
  $('rn_start').value=r.start_date||''; $('rn_exp').value=r.expire_date||''; $('rn_rem').value=r.remind_days||30;
  $('rn_cyc').value=r.cycle||'年付'; $('rn_cost').value=r.cost??''; $('rn_st').value=r.status||'生效中';
  $('rn_contact').value=r.contact||''; $('rn_notes').value=r.notes||''; $('mRen').classList.add('open');
}
async function saveRen(){
  const id=$('rn_id').value, b={title:$('rn_title').value,category:$('rn_cat').value,vendor:$('rn_vendor').value,contact:$('rn_contact').value,start_date:$('rn_start').value,expire_date:$('rn_exp').value,remind_days:+$('rn_rem').value||30,cost:$('rn_cost').value===''?null:+$('rn_cost').value,cycle:$('rn_cyc').value,status:$('rn_st').value,notes:$('rn_notes').value};
  if(!b.title.trim()){toast('请填写项目名称');return;}
  await api(id?'/api/renewals/'+id:'/api/renewals',{method:id?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
  cls('mRen'); toast('已保存'); loadRenewals();
}
async function extRen(id){if(!confirm('确认将该项目的到期日期顺延 1 年？'))return;const r=await api(`/api/renewals/${id}/extend`,{method:'POST'});toast('已续期至 '+r.expire_date);loadRenewals();}
async function delRen(id){if(!confirm('确认删除该记录？'))return;await api('/api/renewals/'+id,{method:'DELETE'});loadRenewals();}
async function openMailCfg(){
  try{
    const c=await api('/api/mail/config');
    $('mc_en').checked=!!c.enabled; $('mc_host').value=c.smtp_host||''; $('mc_port').value=c.smtp_port||465;
    $('mc_ssl').checked=c.use_ssl!==false; $('mc_user').value=c.smtp_user||''; $('mc_pass').value=c.smtp_pass||'';
    $('mc_to').value=c.to_emails||''; $('mc_hr').value=c.check_hour??9; if($('mc_wd'))$('mc_wd').checked=!!c.workday_only; $('mMail').classList.add('open');
  }catch(e){toast(e.message);}
}
function _mailPayload(){return {enabled:$('mc_en').checked,smtp_host:$('mc_host').value,smtp_port:+$('mc_port').value||465,use_ssl:$('mc_ssl').checked,smtp_user:$('mc_user').value,smtp_pass:$('mc_pass').value,to_emails:$('mc_to').value,check_hour:+$('mc_hr').value||9,workday_only:$('mc_wd')?$('mc_wd').checked:false};}
async function saveMailCfg(){try{await api('/api/mail/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(_mailPayload())});cls('mMail');toast('邮件预警配置已保存');}catch(e){toast(e.message);}}
async function testMail(){try{toast('正在发送测试邮件...');const r=await api('/api/mail/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(_mailPayload())});toast(r.msg);}catch(e){toast(e.message);}}
async function notifyRenNow(){try{toast('正在检查并发送预警邮件...');const r=await api('/api/renewals/notify-now',{method:'POST'});toast(r.msg);}catch(e){toast(e.message);}}
boot();
/* SEC_OVERRIDE_V2 */
let _secUntil=0, _secCb=null;
window.requireSecAuth=function(cb){
  if(Date.now()<_secUntil){ cb(); return; }
  _secCb=cb; $('sv_pw').value=''; $('sv_err').textContent='';
  $('mSecVer').classList.add('open');
  setTimeout(()=>$('sv_pw').focus(), 50);
};
window.submitSecVer=async function(){
  $('sv_err').textContent='';
  try{
    await api('/api/auth/verify-admin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('sv_pw').value})});
    _secUntil=Date.now()+5*60*1000;
    cls('mSecVer');
    if(_secCb){ const f=_secCb; _secCb=null; f(); }
  }catch(e){ $('sv_err').textContent=e.message||'管理员密码错误'; }
};
window.togSec=function(btn){
  const td=btn.closest('tr').querySelector('.sec'); if(!td)return;
  if(td.textContent!=='••••••••'){ td.textContent='••••••••'; btn.textContent=btn.textContent.length===1?'显':'显示'; return; }
  window.requireSecAuth(()=>{ td.textContent=td.dataset.v; btn.textContent=btn.textContent.length===1?'隐':'隐藏'; });
};
window.copyTxt=function(v){
  const goCopy=()=>navigator.clipboard?navigator.clipboard.writeText(v).then(()=>toast('已复制到剪贴板')):prompt('请手动复制：',v);
  const isSecret=['CHANGE_ME_PASS','CHANGE_ME_PASS','CHANGE_ME_PASS','CHANGE_ME_PASS','CHANGE_ME_WIFI','CHANGE_ME_WIFI','CHANGE_ME_GUEST'].includes(v);
  if(isSecret) window.requireSecAuth(goCopy); else goCopy();
};
/* MOB_DRAWER_JS */
window.toggleMobMenu=function(){
  const s=document.querySelector('.side'), m=$('mobMask');
  if(!s)return;
  const open=!s.classList.contains('mob-open');
  s.classList.toggle('mob-open', open);
  if(m) m.classList.toggle('open', open);
};
window.closeMobMenu=function(){
  const s=document.querySelector('.side'), m=$('mobMask');
  if(s) s.classList.remove('mob-open');
  if(m) m.classList.remove('open');
};
document.querySelectorAll('.nav button').forEach(b=>{
  const orig=b.onclick;
  b.onclick=()=>{ if(orig)orig(); window.closeMobMenu(); };
});
</script>


<!--ITAdmin_GUIDE_START-->
<style id="guide-portal-css">
#guide-portal{display:none;position:fixed;inset:0;z-index:9000;background:#f5f6f8;color:#111827;overflow-y:auto;overflow-x:hidden;-webkit-overflow-scrolling:touch;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;line-height:1.65;}
#guide-portal *{box-sizing:border-box;}
.gp-hero{background:linear-gradient(135deg,#0b0b0c 0%,#1c1d21 100%);color:#fff;padding:28px 20px 26px;}
.gp-hero-in{max-width:1040px;margin:0 auto;}
.gp-hero-top{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:18px;}
.gp-brand{display:flex;align-items:center;gap:12px;}
.gp-hero h1{margin:0 0 8px;font-size:26px;font-weight:700;color:#fff;}
.gp-hero p{margin:0 0 16px;font-size:14px;color:#d1d5db;max-width:720px;}
.gp-addr-bar{display:inline-flex;align-items:center;flex-wrap:wrap;gap:10px;background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.16);border-radius:10px;padding:9px 14px;font-size:13px;color:#f9fafb;}
.gp-nav-wrap{position:sticky;top:0;z-index:20;background:rgba(255,255,255,0.94);backdrop-filter:blur(10px);border-bottom:1px solid #e5e7eb;}
.gp-nav-in{max-width:1040px;margin:0 auto;position:relative;display:flex;align-items:center;}
.gp-nav{flex:1;min-width:0;padding:10px 16px;display:flex;gap:8px;overflow-x:auto;scrollbar-width:none;scroll-behavior:smooth;}
.gp-nav::-webkit-scrollbar{display:none;}
.gp-nav a{flex:0 0 auto;text-decoration:none;color:#374151;background:#f3f4f6;border:1px solid #e5e7eb;padding:6px 12px;border-radius:999px;font-size:13px;font-weight:500;}
.gp-nav a:hover{background:#111;color:#fff;border-color:#111;}
.gp-nav-arrow{display:none;position:absolute;top:50%;transform:translateY(-50%);z-index:3;width:30px;height:30px;border-radius:999px;border:1px solid #d1d5db;background:rgba(255,255,255,0.96);color:#111;font-size:18px;line-height:1;font-weight:600;cursor:pointer;align-items:center;justify-content:center;box-shadow:0 2px 8px rgba(0,0,0,0.12);padding:0;}
.gp-nav-arrow:hover{background:#111;color:#fff;border-color:#111;}
.gp-nav-arrow.prev{left:8px;}
.gp-nav-arrow.next{right:8px;}
.gp-nav-arrow.show{display:inline-flex;}
.gp-main{max-width:1040px;margin:0 auto;padding:20px 16px 40px;display:flex;flex-direction:column;gap:16px;}
.gp-card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:20px;box-shadow:0 1px 3px rgba(0,0,0,0.03);scroll-margin-top:64px;}
.gp-sec-hd{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid #f1f3f5;flex-wrap:wrap;}
.gp-sec-title{display:flex;align-items:center;gap:9px;font-size:16px;font-weight:700;color:#111;}
.gp-num{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:6px;background:#111;color:#fff;font-size:12px;font-weight:700;flex-shrink:0;}
.gp-sub{font-size:12px;color:#6b7280;}
.gp-body{font-size:14px;color:#374151;}
.gp-body p{margin:0 0 8px;}
.gp-body p:last-child{margin-bottom:0;}
.gp-body a{color:#2563eb;text-decoration:underline;text-underline-offset:2px;word-break:break-all;}
.gp-body a:hover{color:#1d4ed8;}
.gp-tag{display:inline-block;padding:2px 8px;border-radius:6px;font-size:12px;font-weight:600;background:#111;color:#fff;}
.gp-warn{margin-top:10px;padding:10px 13px;border-radius:9px;background:#fefce8;border:1px solid #fde047;color:#713f12;font-size:13px;}
.gp-note{margin-top:10px;padding:10px 13px;border-radius:9px;background:#f3f4f6;border-left:3px solid #111;color:#374151;font-size:13px;}
.gp-table{width:100%;border-collapse:collapse;font-size:13.5px;margin-top:4px;}
.gp-table th,.gp-table td{text-align:left;padding:9px 11px;border-bottom:1px solid #eef0f2;}
.gp-table th{background:#f9fafb;color:#4b5563;font-weight:600;font-size:12.5px;}
.gp-table tr:last-child td{border-bottom:none;}
.gp-copy-list{display:flex;flex-direction:column;gap:8px;margin-top:12px;}
.gp-copy-item{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 13px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;}
.gp-copy-txt{min-width:0;flex:1;}
.gp-copy-desc{font-size:13px;font-weight:700;color:#111;margin-bottom:2px;}
.gp-copy-val{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;color:#4b5563;word-break:break-all;}
.gp-copy-btn{appearance:none;border:1px solid #d1d5db;background:#fff;color:#111;border-radius:7px;padding:6px 12px;font-size:12.5px;font-weight:600;cursor:pointer;flex-shrink:0;min-height:32px;}
.gp-copy-btn:hover{background:#111;color:#fff;border-color:#111;}.gp-copy-btns{display:flex;align-items:center;gap:8px;flex-shrink:0;}.gp-dl-btn{display:inline-flex;align-items:center;justify-content:center;gap:4px;text-decoration:none;border:1px solid #111;background:#111;color:#fff;border-radius:7px;padding:6px 12px;font-size:12.5px;font-weight:600;min-height:32px;white-space:nowrap;}.gp-dl-btn:hover{background:#262626;color:#fff;}@media(max-width:768px){.gp-copy-btns{width:100%;display:grid;grid-template-columns:1fr 1fr;}}
.gp-copy-btn.dark{background:rgba(255,255,255,0.14);color:#fff;border-color:rgba(255,255,255,0.28);}
.gp-copy-btn.dark:hover{background:#fff;color:#111;}
.gp-gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px;margin-top:14px;}
.gp-fig{margin:0;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden;background:#f9fafb;cursor:zoom-in;}
.gp-fig img{width:100%;height:190px;object-fit:cover;display:block;background:#eee;}
.gp-fig figcaption{padding:7px 10px;font-size:12px;color:#4b5563;text-align:center;border-top:1px solid #eef0f2;}
.gp-footer{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:22px 20px;text-align:center;margin-top:6px;}
.gp-footer-tip{font-size:13px;color:#6b7280;margin:0;}
.gp-copyright{margin-top:10px;font-size:12px;color:#9ca3af;}
#guide-back-btn{display:none;position:fixed;top:18px;left:18px;z-index:10005;align-items:center;gap:6px;padding:9px 15px;min-height:40px;border-radius:10px;border:1px solid rgba(255,255,255,0.22);background:rgba(255,255,255,0.14);color:#fff;backdrop-filter:blur(8px);font-size:13.5px;font-weight:600;cursor:pointer;}
#gp-lightbox{display:none;position:fixed;inset:0;z-index:10020;background:rgba(0,0,0,0.88);align-items:center;justify-content:center;flex-direction:column;padding:20px;cursor:zoom-out;}
#gp-lightbox img{max-width:95vw;max-height:82vh;border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,0.5);}
#gp-lightbox-cap{color:#e5e7eb;font-size:13.5px;margin-top:12px;text-align:center;}
#gp-toast{position:fixed;bottom:26px;left:50%;transform:translateX(-50%) translateY(16px);background:#111;color:#fff;padding:9px 18px;border-radius:999px;font-size:13px;opacity:0;pointer-events:none;z-index:10030;transition:all 0.2s;}
#gp-toast.show{opacity:1;transform:translateX(-50%) translateY(0);}
#ga-view{max-width:1180px;margin:0 auto;}
.ga-top{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-bottom:16px;}
.ga-top h2{margin:0;font-size:19px;color:#111;}
.ga-actions{display:flex;flex-wrap:wrap;gap:8px;}
.ga-btn{appearance:none;border:1px solid #d1d5db;background:#fff;color:#111;border-radius:8px;padding:8px 14px;font-size:13px;font-weight:600;cursor:pointer;min-height:36px;}
.ga-btn:hover{background:#f3f4f6;}
.ga-btn.pri{background:#111;color:#fff;border-color:#111;}
.ga-btn.pri:hover{background:#262626;}
.ga-btn.dan{color:#b91c1c;border-color:#fecaca;}
.ga-btn.dan:hover{background:#fef2f2;}
.ga-list{display:flex;flex-direction:column;gap:10px;}
.ga-row{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:14px 16px;display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;}
.ga-row.hidden-sec{opacity:0.58;background:#fafafa;}
.ga-info{min-width:220px;flex:1;}
.ga-title{font-size:15px;font-weight:700;color:#111;display:flex;align-items:center;gap:8px;flex-wrap:wrap;}
.ga-meta{font-size:12.5px;color:#6b7280;margin-top:4px;}
.ga-pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;background:#f3f4f6;color:#111;}
.ga-pill.on{background:#111;color:#fff;}
.ga-ops{display:flex;flex-wrap:wrap;gap:6px;}
#ga-modal{display:none;position:fixed;inset:0;z-index:9900;background:rgba(0,0,0,0.55);align-items:center;justify-content:center;padding:16px;}
.ga-dialog{background:#fff;border-radius:14px;width:100%;max-width:740px;max-height:90vh;overflow-y:auto;padding:22px;box-shadow:0 20px 50px rgba(0,0,0,0.25);}
.ga-dialog h3{margin:0 0 16px;font-size:17px;color:#111;}
.ga-field{margin-bottom:13px;}
.ga-field label{display:block;font-size:12.5px;font-weight:600;color:#374151;margin-bottom:5px;}
.ga-field input,.ga-field textarea{width:100%;box-sizing:border-box;border:1px solid #d1d5db;border-radius:8px;padding:9px 11px;font-size:14px;font-family:inherit;}
.ga-field textarea{min-height:110px;resize:vertical;line-height:1.5;}
.ga-field-hd{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:5px;flex-wrap:wrap;}
.ga-field-hd label{margin-bottom:0;}
.ga-mini-btn{appearance:none;border:1px solid #d1d5db;background:#fff;color:#111;border-radius:6px;padding:3px 10px;font-size:12px;font-weight:600;cursor:pointer;line-height:1.4;}
.ga-mini-btn:hover{background:#f3f4f6;}
.ga-link-pop{display:none;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:10px;margin-bottom:8px;}
.ga-link-pop-row{display:grid;grid-template-columns:1fr 1.5fr auto auto;gap:6px;align-items:center;}
.ga-link-pop-row input{font-size:13px;padding:6px 9px;}
.ga-row-2{display:grid;grid-template-columns:1fr 1fr;gap:10px;}
.ga-sub-box{background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;padding:12px;margin-top:6px;}
.ga-copy-edit{display:grid;grid-template-columns:1fr 110px 1.4fr auto;gap:6px;margin-bottom:8px;align-items:center;}
.ga-img-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-top:10px;}
.ga-img-card{border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;background:#fff;padding:6px;}
.ga-img-card img{width:100%;height:96px;object-fit:cover;border-radius:6px;display:block;margin-bottom:6px;}
.ga-img-card input{font-size:12px;padding:5px 7px;margin-bottom:6px;}
.ga-dlg-ft{display:flex;justify-content:flex-end;gap:10px;margin-top:18px;padding-top:14px;border-top:1px solid #eee;}
@media(max-width:768px){
  .gp-hero{padding:22px 16px 20px;}
  .gp-hero h1{font-size:21px;}
  .gp-card{padding:16px;}
  .gp-copy-item{flex-direction:column;align-items:stretch;}
  .gp-copy-item .gp-copy-btn{width:100%;}
  .gp-gallery{grid-template-columns:1fr;}
  .gp-fig img{height:auto;max-height:280px;}
  .ga-row-2,.ga-copy-edit,.ga-link-pop-row{grid-template-columns:1fr;}
  .ga-field input,.ga-field textarea{font-size:16px;}
}
</style>

<div id="guide-portal">
  <header class="gp-hero">
    <div class="gp-hero-in">
      <div class="gp-hero-top">
        <div class="gp-brand">
          <div id="guide-hero-logo"></div>
          <div>
            <div style="font-size:16px;font-weight:700;color:#fff;line-height:1.25;">ITAdmin 企业 IT 行政管理平台</div>
            <div style="font-size:12px;color:#9ca3af;line-height:1.2;margin-top:2px;">Designed by UniverseTianYu</div>
          </div>
        </div>
        <button type="button" id="gp-open-admin-btn" style="display:inline-flex;align-items:center;gap:6px;padding:8px 16px;min-height:38px;border-radius:9px;border:1px solid rgba(255,255,255,0.28);background:#fff;color:#111;font-size:13.5px;font-weight:600;cursor:pointer;white-space:nowrap;">🔐 管理员登录</button>
      </div>
      <h1>办公大楼入驻指南 · IT行政指南</h1>
      <p>欢迎入驻办公大楼！本页面汇总了日常办公、网络与 IT 行政自助指引（管理员可在后台实时编辑）。</p>
      <div class="gp-addr-bar">
        <span>📍 示例市示例区科技园 10 号楼</span>
        <button type="button" class="gp-copy-btn dark" data-copy="示例市示例区科技园 10 号楼">复制地址</button>
      </div>
    </div>
  </header>
  <div class="gp-nav-wrap"><div class="gp-nav-in"><button type="button" class="gp-nav-arrow prev" id="gp-nav-prev" aria-label="向左滚动">‹</button><nav class="gp-nav" id="gp-nav-bar"></nav><button type="button" class="gp-nav-arrow next" id="gp-nav-next" aria-label="向右滚动">›</button></div></div>
  <main class="gp-main">
    <div id="gp-sections-box" style="display:flex;flex-direction:column;gap:16px;"></div>
    <footer class="gp-footer">
      <p class="gp-footer-tip">感谢大家的理解与配合，如有行政疑问可随时联系 <strong>人力行政中心</strong>，IT 问题请联系 <strong>IT 管理员</strong>。</p>
      <div class="gp-copyright">ITAdmin 企业 IT 行政管理平台 · Designed by UniverseTianYu</div>
    </footer>
  </main>
</div>

<button type="button" id="guide-back-btn">← 返回IT行政指南</button>
<div id="gp-lightbox"><img id="gp-lightbox-img" src="" alt=""><div id="gp-lightbox-cap"></div></div>
<div id="gp-toast">已复制</div>

<div id="ga-modal">
  <div class="ga-dialog">
    <h3 id="ga-dlg-title">编辑指南板块</h3>
    <input type="hidden" id="ga-f-id">
    <input type="hidden" id="ga-f-anchor">
    <div class="ga-row-2">
      <div class="ga-field"><label>板块标题 *</label><input id="ga-f-title" placeholder="例如：全楼网络 Wi-Fi"></div>
      <div class="ga-field"><label>右侧副标题</label><input id="ga-f-sub" placeholder="例如：办公与访客无线"></div>
    </div>
    <div class="ga-row-2">
      <div class="ga-field"><label>顶部快捷导航短标签</label><input id="ga-f-nav" placeholder="例如：网络 Wi-Fi"></div>
      <div class="ga-field"><label>排序序号（数字越小越靠前）</label><input id="ga-f-sort" type="number" value="100"></div>
    </div>
    <div class="ga-field">
      <div class="ga-field-hd">
        <label>正文内容（支持直接换行或基础 HTML）</label>
        <button type="button" class="ga-mini-btn" id="ga-ins-link-btn">🔗 插入超链接</button>
      </div>
      <div class="ga-link-pop" id="ga-link-pop">
        <div class="ga-link-pop-row">
          <input id="ga-link-text" placeholder="链接文字（如：点击查看）">
          <input id="ga-link-url" placeholder="链接地址（如：https://...）">
          <button type="button" class="ga-btn pri" id="ga-link-ok" style="min-height:32px;padding:5px 12px;">插入</button>
          <button type="button" class="ga-btn" id="ga-link-cancel" style="min-height:32px;padding:5px 10px;">取消</button>
        </div>
      </div>
      <textarea id="ga-f-content"></textarea>
    </div>
    <div class="ga-field">
      <label>一键复制项（Wi-Fi 密码、打印机指令、月结账号等）</label>
      <div class="ga-sub-box">
        <div id="ga-copy-rows"></div>
        <button type="button" class="ga-btn" id="ga-add-copy-btn">+ 添加复制项</button>
      </div>
    </div>
    <div class="ga-field">
      <label>板块配图（支持多图上传，前端自动压缩）</label>
      <div class="ga-sub-box">
        <button type="button" class="ga-btn" id="ga-up-img-btn">+ 上传图片</button>
        <input type="file" id="ga-img-input" accept="image/*" multiple style="display:none;">
        <div id="ga-img-grid" class="ga-img-grid"></div>
      </div>
    </div>
    <div class="ga-dlg-ft">
      <button type="button" class="ga-btn" id="ga-cancel-btn">取消</button>
      <button type="button" class="ga-btn pri" id="ga-save-btn">保存修改</button>
    </div>
  </div>
</div>

<script id="guide-portal-js">
(function(){
  // 1. 自动在「新增账号」和「改权限」弹窗里注入「IT行政指南」模块复选框
  var doorCbs = document.querySelectorAll('input[type="checkbox"][value="door"]');
  for (var di = 0; di < doorCbs.length; di++) {
    var dLbl = doorCbs[di].closest('label');
    if (dLbl && dLbl.parentElement && !dLbl.parentElement.querySelector('input[value="guide"]')) {
      var gLbl = dLbl.cloneNode(true);
      var gInp = gLbl.querySelector('input[type="checkbox"]');
      if (gInp) {
        gInp.value = 'guide';
        gInp.checked = false;
        gLbl.innerHTML = '';
        gLbl.appendChild(gInp);
        gLbl.appendChild(document.createTextNode(' IT行政指南'));
        dLbl.parentElement.insertBefore(gLbl, dLbl.nextSibling);
      }
    }
  }

  var portal = document.getElementById('guide-portal');
  var openBtn = document.getElementById('gp-open-admin-btn');
  var backBtn = document.getElementById('guide-back-btn');
  var lb = document.getElementById('gp-lightbox');
  var lbImg = document.getElementById('gp-lightbox-img');
  var lbCap = document.getElementById('gp-lightbox-cap');
  var toast = document.getElementById('gp-toast');
  var loginScreen = document.getElementById('loginScreen');
  var appShell = document.getElementById('appShell');

  function esc(s){ return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
  function showToast(msg){
    if (!toast) return;
    toast.textContent = msg || '已复制';
    toast.classList.add('show');
    clearTimeout(window.__gpT);
    window.__gpT = setTimeout(function(){ toast.classList.remove('show'); }, 1800);
  }
  function fbCopy(txt){
    var ta = document.createElement('textarea');
    ta.value = txt; ta.style.position = 'fixed'; ta.style.left = '-9999px';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); showToast('已复制'); } catch(e){ showToast('请手动复制'); }
    document.body.removeChild(ta);
  }
  function copyText(txt){
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(txt).then(function(){ showToast('已复制：' + (txt.length > 22 ? txt.slice(0,22) + '...' : txt)); }).catch(function(){ fbCopy(txt); });
    } else { fbCopy(txt); }
  }

  if (portal && loginScreen) {
    var logoImg = loginScreen.querySelector('img');
    var heroLogo = document.getElementById('guide-hero-logo');
    if (logoImg && heroLogo) {
      var cl = logoImg.cloneNode(true);
      cl.style.cssText = 'height:34px;width:auto;filter:brightness(0) invert(1);display:block;';
      heroLogo.appendChild(cl);
    }

    portal.addEventListener('click', function(e){
      var dlBtn = e.target.closest('.gp-dl-btn'); if (dlBtn) { e.preventDefault(); if (dlBtn.dataset.busy) return; dlBtn.dataset.busy='1'; var oldTxt=dlBtn.textContent, href=dlBtn.getAttribute('href'), fn=decodeURIComponent((href.split('/').pop()||'printer.zip')); dlBtn.textContent='下载中...'; fetch(href).then(function(r){ if(!r.ok) throw new Error('HTTP '+r.status); return r.blob(); }).then(function(b){ var u=URL.createObjectURL(b), a=document.createElement('a'); a.href=u; a.download=fn; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function(){ URL.revokeObjectURL(u); }, 5000); dlBtn.textContent=oldTxt; delete dlBtn.dataset.busy; showToast('已开始保存：'+fn); }).catch(function(err){ dlBtn.textContent=oldTxt; delete dlBtn.dataset.busy; showToast('下载失败：'+err.message); }); return; } /*__gpDlHandler*/ var cbtn = e.target.closest('[data-copy]');
      if (cbtn) { copyText(cbtn.getAttribute('data-copy')); return; }
      var fig = e.target.closest('.gp-fig');
      if (fig && lb) {
        var im = fig.querySelector('img');
        var cap = fig.querySelector('figcaption');
        lbImg.src = im ? im.src : '';
        lbCap.textContent = cap ? cap.textContent : '';
        lb.style.display = 'flex';
      }
    });
    if (lb) lb.addEventListener('click', function(){ lb.style.display = 'none'; });

    function renderSections(list){
      var nav = document.getElementById('gp-nav-bar');
      var box = document.getElementById('gp-sections-box');
      if (!nav || !box) return;
      var navHtml = '', boxHtml = '';
      for (var i = 0; i < list.length; i++) {
        var s = list[i];
        var num = (i + 1 < 10 ? '0' : '') + (i + 1);
        var aid = 'gp-sec-' + (s.anchor || s.id);
        navHtml += '<a href="#' + esc(aid) + '">' + esc(s.nav_label || s.title) + '</a>';
        var copyHtml = '';
        if (s.copy_items && s.copy_items.length) {
          copyHtml += '<div class="gp-copy-list">';
          for (var j = 0; j < s.copy_items.length; j++) {
            var ci = s.copy_items[j];
            var dlMap={'一层打印机':'一层打印机10.0.16.11.zip','二层A区打印机':'二层A区10.0.16.21.zip','二层B区打印机':'二层B区10.0.26.22.zip','三层打印机':'三层打印机10.0.16.31.rar','四层打印机':'四层10.0.16.41.zip','五层打印机':'五层10.0.16.51.zip'};var dlUrl=ci.dl||(dlMap[ci.desc]?('/public/printer-pkg/'+encodeURIComponent(dlMap[ci.desc])):'');var dlHtml=dlUrl?('<a class="gp-dl-btn" href="'+esc(dlUrl)+'" download>⬇ 下载安装包</a>'):'';copyHtml += '<div class="gp-copy-item"><div class="gp-copy-txt"><div class="gp-copy-desc">' + esc(ci.desc) + '</div><div class="gp-copy-val">' + esc(ci.text) + '</div></div><div class="gp-copy-btns">' + dlHtml + '<button type="button" class="gp-copy-btn" data-copy="' + esc(ci.text) + '">' + esc(ci.label || '复制') + '</button></div></div>';
          }
          copyHtml += '</div>';
        }
        var imgHtml = '';
        if (s.images && s.images.length) {
          imgHtml += '<div class="gp-gallery">';
          for (var k = 0; k < s.images.length; k++) {
            var im = s.images[k];
            imgHtml += '<figure class="gp-fig"><img src="' + esc(im.url) + '" loading="lazy" alt="' + esc(im.caption || s.title) + '"><figcaption>' + esc(im.caption || '点击放大查看') + '（点击放大）</figcaption></figure>';
          }
          imgHtml += '</div>';
        }
        var tmpBody = document.createElement('div');
        tmpBody.innerHTML = s.content_html || '';
        boxHtml += '<section class="gp-card" id="' + esc(aid) + '"><div class="gp-sec-hd"><div class="gp-sec-title"><span class="gp-num">' + num + '</span>' + esc(s.title) + '</div>' + (s.subtitle ? '<span class="gp-sub">' + esc(s.subtitle) + '</span>' : '') + '</div><div class="gp-body">' + tmpBody.innerHTML + '</div>' + copyHtml + imgHtml + '</section>';
      }
      nav.innerHTML = navHtml;
      box.innerHTML = boxHtml;
      if (typeof updateNavArrows === 'function') setTimeout(updateNavArrows, 30);
    }

    var navEl = document.getElementById('gp-nav-bar');
    var navPrev = document.getElementById('gp-nav-prev');
    var navNext = document.getElementById('gp-nav-next');
    function updateNavArrows(){
      if (!navEl || !navPrev || !navNext) return;
      var maxScroll = navEl.scrollWidth - navEl.clientWidth;
      if (maxScroll <= 4) {
        navPrev.classList.remove('show');
        navNext.classList.remove('show');
        return;
      }
      navPrev.classList.toggle('show', navEl.scrollLeft > 4);
      navNext.classList.toggle('show', navEl.scrollLeft < maxScroll - 4);
    }
    if (navEl && navPrev && navNext) {
      navPrev.addEventListener('click', function(){ navEl.scrollBy({ left: -260, behavior: 'smooth' }); });
      navNext.addEventListener('click', function(){ navEl.scrollBy({ left: 260, behavior: 'smooth' }); });
      navEl.addEventListener('scroll', updateNavArrows);
      navEl.addEventListener('wheel', function(e){
        if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
          e.preventDefault();
          navEl.scrollLeft += e.deltaY;
        }
      }, { passive: false });
      window.addEventListener('resize', updateNavArrows);
    }

    function loadGuide(){
      fetch('/public/guide?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
        if (d && d.ok && d.sections) renderSections(d.sections);
      }).catch(function(){});
    }

    var showAdminLogin = false;
    function isLoginActive(){
      var st = window.getComputedStyle(loginScreen);
      var appShown = appShell && appShell.classList.contains('show');
      return st.display !== 'none' && !appShown;
    }
    function syncState(){
      if (!isLoginActive()) {
        portal.style.display = 'none';
        backBtn.style.display = 'none';
        showAdminLogin = false;
        return;
      }
      if (window.__ITAdmin_SHOW_LOGIN) {
        showAdminLogin = true;
        window.__ITAdmin_SHOW_LOGIN = false;
      }
      if (showAdminLogin) {
        portal.style.display = 'none';
        backBtn.style.display = 'inline-flex';
      } else {
        portal.style.display = 'block';
        backBtn.style.display = 'none';
        loadGuide();
      }
    }

    if (openBtn) openBtn.addEventListener('click', function(){
      showAdminLogin = true;
      syncState();
      var inp = loginScreen.querySelector('input');
      if (inp) setTimeout(function(){ inp.focus(); }, 60);
    });
    backBtn.addEventListener('click', function(){
      showAdminLogin = false;
      syncState();
    });

    var mo = new MutationObserver(syncState);
    mo.observe(loginScreen, { attributes: true, attributeFilter: ['style', 'class'] });
    if (appShell) mo.observe(appShell, { attributes: true, attributeFilter: ['style', 'class'] });
    syncState();
    setTimeout(syncState, 200);
    setTimeout(syncState, 600);
  }

  // 2. 后台管理逻辑（原生点击 data-v="guide" 时加载列表）
  var gaModal = document.getElementById('ga-modal');
  var guideNavBtn = document.querySelector('button[data-v="guide"]');
  if (!gaModal || !guideNavBtn) return;

  var sectionsCache = [], editCopies = [], editImages = [];
  guideNavBtn.addEventListener('click', function(){ setTimeout(loadAdminList, 30); });

  function loadAdminList(){
    fetch('/api/guide/sections?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (!d || !d.ok) return;
      sectionsCache = d.sections || [];
      renderAdminList();
    });
  }
  function renderAdminList(){
    var box = document.getElementById('ga-list');
    if (!box) return;
    var html = '';
    for (var i = 0; i < sectionsCache.length; i++) {
      var s = sectionsCache[i];
      html += '<div class="ga-row ' + (s.visible ? '' : 'hidden-sec') + '">' +
        '<div class="ga-info">' +
          '<div class="ga-title"><span class="ga-pill ' + (s.visible ? 'on' : '') + '">' + (s.visible ? '显示中' : '已隐藏') + '</span><span>' + esc(s.title) + '</span>' + (s.subtitle ? '<span style="font-size:12px;color:#6b7280;font-weight:400;">· ' + esc(s.subtitle) + '</span>' : '') + '</div>' +
          '<div class="ga-meta">排序 ' + s.sort_order + ' ｜ 导航：' + esc(s.nav_label) + ' ｜ 复制项 ' + (s.copy_items || []).length + ' 个 ｜ 配图 ' + (s.images || []).length + ' 张</div>' +
        '</div>' +
        '<div class="ga-ops">' +
          '<button type="button" class="ga-btn" data-act="up" data-id="' + s.id + '">↑</button>' +
          '<button type="button" class="ga-btn" data-act="down" data-id="' + s.id + '">↓</button>' +
          '<button type="button" class="ga-btn" data-act="edit" data-id="' + s.id + '">编辑</button>' +
          '<button type="button" class="ga-btn" data-act="toggle" data-id="' + s.id + '">' + (s.visible ? '隐藏' : '显示') + '</button>' +
          '<button type="button" class="ga-btn dan" data-act="del" data-id="' + s.id + '">删除</button>' +
        '</div></div>';
    }
    box.innerHTML = html || '<div style="padding:30px;text-align:center;color:#6b7280;">暂无指南板块，点击右上角新增</div>';
  }

  document.getElementById('ga-list').addEventListener('click', function(e){
    var btn = e.target.closest('[data-act]');
    if (!btn) return;
    var act = btn.getAttribute('data-act'), id = parseInt(btn.getAttribute('data-id'), 10);
    if (act === 'edit') {
      var sec = sectionsCache.find(function(x){ return x.id === id; });
      if (sec) openEditor(sec);
    } else if (act === 'del') {
      if (!confirm('确定删除该指南板块吗？')) return;
      fetch('/api/guide/delete', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id:id}) }).then(loadAdminList);
    } else if (act === 'toggle') {
      fetch('/api/guide/toggle', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id:id}) }).then(loadAdminList);
    } else if (act === 'up' || act === 'down') {
      fetch('/api/guide/reorder', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id:id, direction:act}) }).then(loadAdminList);
    }
  });

  function renderCopyRows(){
    var box = document.getElementById('ga-copy-rows'), html = '';
    for (var i = 0; i < editCopies.length; i++) {
      var c = editCopies[i];
      html += '<div class="ga-copy-edit">' +
        '<input data-ci="' + i + '" data-k="desc" placeholder="说明" value="' + esc(c.desc) + '">' +
        '<input data-ci="' + i + '" data-k="label" placeholder="按钮名" value="' + esc(c.label || '复制') + '">' +
        '<input data-ci="' + i + '" data-k="text" placeholder="复制内容" value="' + esc(c.text) + '">' +
        '<button type="button" class="ga-btn dan" data-del-ci="' + i + '">删</button>' +
      '</div>';
    }
    box.innerHTML = html;
  }
  document.getElementById('ga-copy-rows').addEventListener('input', function(e){
    var ci = e.target.getAttribute('data-ci'), k = e.target.getAttribute('data-k');
    if (ci !== null && k) editCopies[parseInt(ci,10)][k] = e.target.value;
  });
  document.getElementById('ga-copy-rows').addEventListener('click', function(e){
    var b = e.target.closest('[data-del-ci]');
    if (b) { editCopies.splice(parseInt(b.getAttribute('data-del-ci'),10), 1); renderCopyRows(); }
  });
  document.getElementById('ga-add-copy-btn').addEventListener('click', function(){ editCopies.push({ desc:'', label:'复制', text:'' }); renderCopyRows(); });

  function renderImgGrid(){
    var box = document.getElementById('ga-img-grid'), html = '';
    for (var i = 0; i < editImages.length; i++) {
      var im = editImages[i];
      html += '<div class="ga-img-card"><img src="' + esc(im.url) + '"><input data-ii="' + i + '" placeholder="图片说明（可选）" value="' + esc(im.caption) + '"><button type="button" class="ga-btn dan" style="width:100%;" data-del-ii="' + i + '">删除图片</button></div>';
    }
    box.innerHTML = html;
  }
  document.getElementById('ga-img-grid').addEventListener('input', function(e){
    var ii = e.target.getAttribute('data-ii');
    if (ii !== null) editImages[parseInt(ii,10)].caption = e.target.value;
  });
  document.getElementById('ga-img-grid').addEventListener('click', function(e){
    var b = e.target.closest('[data-del-ii]');
    if (b) { editImages.splice(parseInt(b.getAttribute('data-del-ii'),10), 1); renderImgGrid(); }
  });

  function compressAndUpload(file){
    return new Promise(function(resolve){
      var reader = new FileReader();
      reader.onload = function(ev){
        var img = new Image();
        img.onload = function(){
          var w = img.width, h = img.height, maxW = 1280;
          if (w > maxW) { h = Math.round(h * maxW / w); w = maxW; }
          var cv = document.createElement('canvas');
          cv.width = w; cv.height = h;
          cv.getContext('2d').drawImage(img, 0, 0, w, h);
          fetch('/api/guide/upload-img', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({data_url:cv.toDataURL('image/jpeg', 0.82)}) })
            .then(function(r){ return r.json(); })
            .then(function(d){ if (d && d.ok) editImages.push({ url:d.url, caption:'' }); resolve(); })
            .catch(function(){ resolve(); });
        };
        img.src = ev.target.result;
      };
      reader.readAsDataURL(file);
    });
  }

  var imgInput = document.getElementById('ga-img-input');
  document.getElementById('ga-up-img-btn').addEventListener('click', function(){ imgInput.value = ''; imgInput.click(); });
  imgInput.addEventListener('change', function(){
    var files = Array.prototype.slice.call(imgInput.files || []);
    if (files.length) Promise.all(files.map(compressAndUpload)).then(renderImgGrid);
  });

  function openEditor(sec){
    document.getElementById('ga-dlg-title').textContent = sec ? '编辑指南板块' : '新增指南板块';
    document.getElementById('ga-f-id').value = sec ? sec.id : '';
    document.getElementById('ga-f-anchor').value = sec ? (sec.anchor || '') : '';
    document.getElementById('ga-f-title').value = sec ? (sec.title || '') : '';
    document.getElementById('ga-f-sub').value = sec ? (sec.subtitle || '') : '';
    document.getElementById('ga-f-nav').value = sec ? (sec.nav_label || '') : '';
    document.getElementById('ga-f-sort').value = sec ? (sec.sort_order || 100) : ((sectionsCache.length + 1) * 10);
    document.getElementById('ga-f-content').value = sec ? (sec.content_html || '') : '';
    var linkPop = document.getElementById('ga-link-pop');
    if (linkPop) linkPop.style.display = 'none';
    editCopies = sec ? JSON.parse(JSON.stringify(sec.copy_items || [])) : [];
    editImages = sec ? JSON.parse(JSON.stringify(sec.images || [])) : [];
    renderCopyRows();
    renderImgGrid();
    gaModal.style.display = 'flex';
  }

  var contentEl = document.getElementById('ga-f-content');
  var linkPop = document.getElementById('ga-link-pop');
  var linkTextEl = document.getElementById('ga-link-text');
  var linkUrlEl = document.getElementById('ga-link-url');
  var savedSel = { start: 0, end: 0 };

  function closeLinkPop(){
    if (linkPop) linkPop.style.display = 'none';
  }
  function commitLinkInsert(){
    var rawUrl = (linkUrlEl.value || '').trim();
    if (!rawUrl) { alert('请输入链接地址'); linkUrlEl.focus(); return; }
    if (/^(javascript|data|vbscript):/i.test(rawUrl)) { alert('不支持的链接协议'); linkUrlEl.focus(); return; }
    if (!/^(https?:\/\/|mailto:|tel:|\/|#)/i.test(rawUrl)) rawUrl = 'https://' + rawUrl;
    var rawText = (linkTextEl.value || '').trim() || rawUrl;
    var tag = '<a href="' + esc(rawUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(rawText) + '</a>';
    var val = contentEl.value || '';
    var s = typeof savedSel.start === 'number' ? savedSel.start : val.length;
    var e = typeof savedSel.end === 'number' ? savedSel.end : s;
    contentEl.value = val.slice(0, s) + tag + val.slice(e);
    closeLinkPop();
    contentEl.focus();
    var pos = s + tag.length;
    if (contentEl.setSelectionRange) contentEl.setSelectionRange(pos, pos);
  }
  document.getElementById('ga-ins-link-btn').addEventListener('click', function(){
    if (!linkPop) return;
    if (linkPop.style.display === 'block') { closeLinkPop(); return; }
    savedSel.start = typeof contentEl.selectionStart === 'number' ? contentEl.selectionStart : contentEl.value.length;
    savedSel.end = typeof contentEl.selectionEnd === 'number' ? contentEl.selectionEnd : savedSel.start;
    var selText = contentEl.value.slice(savedSel.start, savedSel.end).trim();
    linkTextEl.value = selText;
    linkUrlEl.value = '';
    linkPop.style.display = 'block';
    setTimeout(function(){ (selText ? linkUrlEl : linkTextEl).focus(); }, 20);
  });
  document.getElementById('ga-link-ok').addEventListener('click', commitLinkInsert);
  document.getElementById('ga-link-cancel').addEventListener('click', closeLinkPop);
  [linkTextEl, linkUrlEl].forEach(function(inp){
    inp.addEventListener('keydown', function(ev){
      if (ev.key === 'Enter') { ev.preventDefault(); commitLinkInsert(); }
      else if (ev.key === 'Escape') { ev.preventDefault(); closeLinkPop(); }
    });
  });

  document.getElementById('ga-add-btn').addEventListener('click', function(){ openEditor(null); });
  document.getElementById('ga-cancel-btn').addEventListener('click', function(){ gaModal.style.display = 'none'; });
  document.getElementById('ga-save-btn').addEventListener('click', function(){
    var rawHtml = document.getElementById('ga-f-content').value;
    if (rawHtml && !/<(p|div|table|ul|ol|li|br|h[1-6]|blockquote)\b/i.test(rawHtml)) rawHtml = '<p>' + rawHtml.split(String.fromCharCode(10)).join('<br>') + '</p>';
    var payload = {
      id: document.getElementById('ga-f-id').value ? parseInt(document.getElementById('ga-f-id').value, 10) : null,
      anchor: document.getElementById('ga-f-anchor').value,
      title: document.getElementById('ga-f-title').value,
      subtitle: document.getElementById('ga-f-sub').value,
      nav_label: document.getElementById('ga-f-nav').value,
      sort_order: parseInt(document.getElementById('ga-f-sort').value, 10) || 100,
      content_html: rawHtml,
      copy_items: editCopies.filter(function(x){ return x.text && x.text.trim(); }),
      images: editImages
    };
    fetch('/api/guide/save', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) })
      .then(function(r){ return r.json(); })
      .then(function(d){
        if (d && d.ok) { gaModal.style.display = 'none'; loadAdminList(); }
        else alert((d && d.error) || '保存失败');
      });
  });

  var pdfInput = document.getElementById('ga-pdf-input');
  document.getElementById('ga-pdf-btn').addEventListener('click', function(){ pdfInput.value = ''; pdfInput.click(); });
  pdfInput.addEventListener('change', function(){
    var f = pdfInput.files && pdfInput.files[0];
    if (!f) return;
    var btn = document.getElementById('ga-pdf-btn');
    btn.textContent = '正在提取配图...';
    fetch('/api/guide/import-pdf', { method:'POST', headers:{'Content-Type':'application/octet-stream'}, body:f })
      .then(function(r){ return r.json(); })
      .then(function(d){
        btn.textContent = '📄 从 PDF 一键导入配图';
        if (d && d.ok) { alert('导入成功！已提取 ' + d.count + ' 张高清实拍图并自动绑定到对应板块。'); loadAdminList(); }
        else alert((d && d.error) || '导入失败');
      }).catch(function(){ btn.textContent = '📄 从 PDF 一键导入配图'; alert('导入失败'); });
  });

  document.getElementById('ga-reset-btn').addEventListener('click', function(){
    if (!confirm('确定恢复为默认的《办公大楼入驻指南》全部板块吗？（已导入的配图会保留）')) return;
    fetch('/api/guide/reset', { method:'POST' }).then(loadAdminList);
  });
})();
</script>
<!--ITAdmin_GUIDE_END-->

<!--ITAdmin_V8_JS_START-->
<style id="v8-css">
.v8-wrap{max-width:1180px;margin:0 auto;}
.v8-card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:20px;box-shadow:0 1px 3px rgba(0,0,0,0.03);}
.v8-hd{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px;padding-bottom:12px;border-bottom:1px solid #f1f3f5;}
.v8-hd h3{margin:0;font-size:17px;color:#111;}
.v8-sub{font-size:12.5px;color:#6b7280;margin-top:3px;}
.v8-toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px;}
.v8-inp{width:100%;box-sizing:border-box;border:1px solid #d1d5db;border-radius:8px;padding:8px 11px;font-size:13.5px;background:#fff;color:#111;}
.v8-btn{appearance:none;border:1px solid #d1d5db;background:#fff;color:#111;border-radius:8px;padding:8px 14px;font-size:13px;font-weight:600;cursor:pointer;min-height:36px;white-space:nowrap;}
.v8-btn:hover{background:#f3f4f6;}
.v8-btn.pri{background:#111;color:#fff;border-color:#111;}
.v8-btn.pri:hover{background:#262626;}
.v8-btn.sm{padding:4px 10px;font-size:12px;min-height:28px;}
.v8-btn.dan{color:#b91c1c;border-color:#fecaca;}
.v8-mode-tabs{display:inline-flex;background:#f3f4f6;padding:3px;border-radius:9px;gap:4px;}
.v8-tab{border:none;background:transparent;color:#4b5563;padding:6px 14px;border-radius:7px;font-size:13px;font-weight:600;cursor:pointer;}
.v8-tab.act{background:#111;color:#fff;}
.v8-summary{display:flex;gap:16px;flex-wrap:wrap;padding:12px 15px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;margin-bottom:14px;font-size:13.5px;color:#111;}
.v8-tbl-wrap{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;}
.v8-tbl{width:100%;border-collapse:collapse;font-size:13px;}
.v8-tbl th,.v8-tbl td{text-align:left;padding:9px 10px;border-bottom:1px solid #eef0f2;vertical-align:middle;}
.v8-tbl th{background:#f9fafb;color:#4b5563;font-weight:600;font-size:12.5px;white-space:nowrap;}
.v8-empty{text-align:center;padding:28px;color:#6b7280;font-size:13.5px;}
.v8-checks{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:8px;}
.v8-chk{display:flex;align-items:center;gap:8px;padding:8px 11px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;font-size:13px;color:#111;cursor:pointer;}
.v8-pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;background:#f3f4f6;color:#111;}
.v8-pill.dk{background:#111;color:#fff;}
@media(max-width:768px){
  .v8-card{padding:14px;}
  .v8-inp{max-width:100%!important;font-size:16px;}
  .v8-toolbar .v8-btn{width:100%;}
}
</style>

<script id="v8-js">
(function(){
  function esc(s){ return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
  function fmtSize(b){ return b >= 1048576 ? (b/1048576).toFixed(2)+' MB' : (b/1024).toFixed(1)+' KB'; }
  function postAudit(module, action, detail){
    fetch('/api/audit/log', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({module:module, action:action, detail:detail}) }).catch(function(){});
  }

  // 1. 监听网络运维中的「显示/复制」密码按钮，上报详细审计日志
  document.addEventListener('click', function(e){
    var btn = e.target.closest('button');
    if (!btn) return;
    var txt = (btn.innerText || '').trim();
    if ((txt === '显示' || txt === '复制') && btn.closest('section[id^="v-net"]')) {
      var tr = btn.closest('tr');
      var itemName = tr && tr.cells && tr.cells[0] ? tr.cells[0].innerText.trim() : '网络凭据';
      postAudit('网络运维', (txt === '显示' ? '查看' : '复制') + '网络/Wi-Fi密码', itemName);
    }
  });

  // 2. 入离职交接单逻辑
  var hoMode = 'offboard';
  var hoEmps = [];
  var hoCur = null;
  var CHECKS = {
    offboard: [
      '电脑主机/笔记本及原装电源适配器已核验收回',
      '显示器及配套视频线、电源线已收回',
      '键鼠、扩展坞、转接头等办公配件已收回',
      '门禁人脸通行权限已注销（B2/B1/1F）',
      '飞书、企业邮箱及内部系统账号权限已回收',
      '办公工位个人物品及行政物资已清理交接'
    ],
    onboard: [
      '电脑及原装电源适配器已核验开机正常',
      '显示器及配套视频线、电源线配置完整',
      '键鼠、扩展坞、转接头等配件已发放',
      '门禁人脸通行权限已录入（B2/B1/1F）',
      'ASSET-5G 办公 Wi-Fi 及对应楼层打印机已安装',
      '常规办公用品已按需领用'
    ]
  };

  var hoDate = document.getElementById('hoDate');
  if (hoDate) hoDate.value = new Date().toISOString().slice(0, 10);

  function renderHoChecks(){
    var box = document.getElementById('hoChecks');
    if (!box) return;
    var list = CHECKS[hoMode] || [];
    box.innerHTML = list.map(function(t, i){
      return '<label class="v8-chk"><input type="checkbox" class="ho-chk-inp" value="' + esc(t) + '" ' + (hoMode === 'onboard' ? 'checked' : '') + '><span>' + esc(t) + '</span></label>';
    }).join('');
  }

  function loadHoEmps(){
    fetch('/api/handover/employees?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (!d || !d.ok) return;
      hoEmps = d.items || [];
      fillHoSelect('');
    });
  }

  function fillHoSelect(kw){
    var sel = document.getElementById('hoSelect');
    if (!sel) return;
    var curVal = sel.value;
    var k = (kw || '').trim().toLowerCase();
    var filtered = hoEmps.filter(function(e){ return !k || e.name.toLowerCase().indexOf(k) !== -1 || (e.department || '').toLowerCase().indexOf(k) !== -1; });
    sel.innerHTML = '<option value="">-- 请选择员工（共 ' + filtered.length + ' 人）--</option>' +
      filtered.map(function(e){
        return '<option value="' + esc(e.name) + '">' + esc(e.name) + (e.department ? '（' + esc(e.department) + '）' : '') + ' · ' + e.total_qty + ' 台 / ' + e.item_count + ' 条</option>';
      }).join('');
    if (curVal && filtered.some(function(e){ return e.name === curVal; })) sel.value = curVal;
  }

  function loadHoDetail(name){
    if (!name) {
      hoCur = null;
      document.getElementById('hoSummary').style.display = 'none';
      document.getElementById('hoRosterBox').style.display = 'none';
      document.getElementById('hoCheckBox').style.display = 'none';
      document.getElementById('hoTableBox').innerHTML = '<div class="v8-empty">请先在上方搜索或选择一名员工，系统将自动汇总其名下全部设备</div>';
      return;
    }
    fetch('/api/handover/detail?name=' + encodeURIComponent(name) + '&t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (!d || !d.ok) return;
      hoCur = d;
      var totalQty = 0, totalPrice = 0;
      (d.assets || []).forEach(function(a){ totalQty += (a.quantity || 1); totalPrice += (parseFloat(a.price) || 0); });
      var sum = document.getElementById('hoSummary');
      sum.style.display = 'flex';
      sum.innerHTML = '<span><strong>员工姓名：</strong>' + esc(d.name) + '</span>' +
        '<span><strong>所属部门：</strong>' + esc(d.department || '未填') + '</span>' +
        '<span><strong>名下资产：</strong>' + (d.assets || []).length + ' 条 / ' + totalQty + ' 台</span>' +
        '<span><strong>参考原值：</strong>¥' + totalPrice.toFixed(2) + '</span>';

      var tbox = document.getElementById('hoTableBox');
      if (!d.assets || !d.assets.length) {
        tbox.innerHTML = '<div class="v8-empty">该员工名下暂无登记在册的固定资产</div>';
      } else {
        tbox.innerHTML = '<table class="v8-tbl"><thead><tr><th style="width:36px;"><input type="checkbox" id="hoAllChk" checked></th><th>资产编号</th><th>领域/分类</th><th>资产名称与品牌型号</th><th>SN 序列号</th><th>数量</th><th>配件/备注</th><th>状态</th></tr></thead><tbody>' +
          d.assets.map(function(a, idx){
            var spec = [a.name, a.brand, a.model].filter(Boolean).join(' / ');
            var note = [a.accessories, a.notes].filter(Boolean).join('；');
            return '<tr><td><input type="checkbox" class="ho-row-chk" data-idx="' + idx + '" checked></td>' +
              '<td><strong>' + esc(a.asset_code || '未编号') + '</strong></td>' +
              '<td><span class="v8-pill">' + esc(a.asset_domain || 'IT资产') + '</span> ' + esc(a.category) + '</td>' +
              '<td>' + esc(spec) + '</td>' +
              '<td style="font-family:monospace;font-size:12px;">' + esc(a.serial_number || '-') + '</td>' +
              '<td>' + (a.quantity || 1) + '</td>' +
              '<td style="color:#4b5563;">' + esc(note || '-') + '</td>' +
              '<td>' + esc(a.status || '-') + '</td></tr>';
          }).join('') + '</tbody></table>';
        var allChk = document.getElementById('hoAllChk');
        if (allChk) allChk.addEventListener('change', function(){
          document.querySelectorAll('.ho-row-chk').forEach(function(c){ c.checked = allChk.checked; });
        });
      }

      var rbox = document.getElementById('hoRosterBox');
      if (d.roster && d.roster.length) {
        rbox.style.display = 'block';
        rbox.innerHTML = '<div style="font-size:13px;font-weight:700;margin-bottom:6px;color:#111;">关联特殊/自备设备记录（' + d.roster.length + ' 条）</div>' +
          '<table class="v8-tbl"><thead><tr><th>类型</th><th>设备信息</th><th>型号详情</th><th>序列号</th><th>备注</th></tr></thead><tbody>' +
          d.roster.map(function(r){ return '<tr><td>' + esc(r.roster_type) + '</td><td>' + esc(r.device_info) + '</td><td>' + esc(r.model_detail) + '</td><td>' + esc(r.serial_number || '-') + '</td><td>' + esc(r.notes || '-') + '</td></tr>'; }).join('') +
          '</tbody></table>';
      } else {
        rbox.style.display = 'none';
      }

      document.getElementById('hoCheckBox').style.display = 'block';
      renderHoChecks();
    });
  }

  function printHandover(){
    if (!hoCur) { alert('请先选择一名员工'); return; }
    var picked = [];
    document.querySelectorAll('.ho-row-chk:checked').forEach(function(c){
      var a = hoCur.assets[parseInt(c.getAttribute('data-idx'), 10)];
      if (a) picked.push(a);
    });
    if (!picked.length && !confirm('当前未勾选任何资产设备，仍要打印空白交接单吗？')) return;

    var dt = (document.getElementById('hoDate') && document.getElementById('hoDate').value) || new Date().toISOString().slice(0, 10);
    var docNo = 'ASSET-HO-' + dt.replace(/-/g, '') + '-' + String(Math.floor(1000 + Math.random() * 9000));
    var docTitle = hoMode === 'offboard' ? '资产交接单' : '资产领用单';
    var remark = (document.getElementById('hoRemark') && document.getElementById('hoRemark').value) || '';
    var checksHtml = '';
    document.querySelectorAll('.ho-chk-inp').forEach(function(c){
      checksHtml += '<div class="chk-item"><span class="box">' + (c.checked ? '☑' : '☐') + '</span><span>' + esc(c.value) + '</span></div>';
    });

    var logoEl = document.querySelector('#loginScreen img, aside.side img');
    var logoSrc = logoEl ? logoEl.getAttribute('src') : '';
    var rowsHtml = picked.length ? picked.map(function(a, i){
      var spec = [a.name, a.brand, a.model].filter(Boolean).join(' / ');
      var note = [a.accessories, a.notes].filter(Boolean).join('；');
      return '<tr><td style="text-align:center;">' + (i + 1) + '</td><td>' + esc(a.asset_code || '未编号') + '</td><td>' + esc(a.category) + '</td><td>' + esc(spec) + '</td><td style="font-family:monospace;font-size:11px;">' + esc(a.serial_number || '-') + '</td><td style="text-align:center;">' + (a.quantity || 1) + '</td><td>' + esc(note || '-') + '</td><td style="text-align:center;">☐ 完好 / ☐ 异常</td></tr>';
    }).join('') : '<tr><td colspan="8" style="text-align:center;padding:18px;color:#666;">无在册固定资产</td></tr>';

    var win = window.open('', '_blank', 'width=960,height=800');
    if (!win) { alert('浏览器拦截了打印弹窗，请允许本站弹出窗口'); return; }
    win.document.write('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>' + docTitle + ' - ' + esc(hoCur.name) + '</title><style>' +
      '@page{size:A4;margin:14mm;}body{font-family:"PingFang SC","Microsoft YaHei",sans-serif;color:#111;margin:0;padding:16px;font-size:12.5px;line-height:1.55;}' +
      '.top{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #111;padding-bottom:10px;margin-bottom:14px;}' +
      '.top img{height:34px;width:auto;}.title{text-align:center;font-size:20px;font-weight:700;letter-spacing:1px;margin:10px 0 14px;}' +
      '.meta{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;background:#f7f7f7;border:1px solid #d1d5db;padding:10px 12px;margin-bottom:14px;}' +
      'table{width:100%;border-collapse:collapse;margin-bottom:14px;}th,td{border:1px solid #9ca3af;padding:7px 8px;text-align:left;}th{background:#f3f4f6;font-weight:700;}' +
      '.sec-t{font-weight:700;font-size:13px;margin:12px 0 6px;}.chk-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px 14px;border:1px solid #d1d5db;padding:10px 12px;margin-bottom:14px;}' +
      '.chk-item{display:flex;gap:6px;align-items:flex-start;}.box{font-size:14px;line-height:1.2;}' +
      '.remark{border:1px solid #d1d5db;padding:8px 12px;min-height:36px;margin-bottom:18px;}' +
      '.signs{display:grid;grid-template-columns:repeat(2,1fr);gap:18px 28px;margin-top:20px;}.sig{border-bottom:1px solid #111;padding-bottom:26px;font-size:12.5px;}' +
      '.no-print{text-align:center;margin-bottom:14px;}.no-print button{background:#111;color:#fff;border:none;padding:9px 24px;border-radius:8px;font-size:14px;cursor:pointer;}' +
      '@media print{.no-print{display:none;}body{padding:0;}}' +
      '</style></head><body>' +
      '<div class="no-print"><button onclick="window.print()">🖨️ 立即打印 / 另存为 PDF</button></div>' +
      '<div class="top">' + (logoSrc ? '<img src="' + logoSrc + '">' : '<strong>示例科技有限公司</strong>') + '<div style="text-align:right;font-size:11.5px;color:#4b5563;"><div>示例科技有限公司</div><div>单号：' + docNo + '</div></div></div>' +
      '<div class="title">' + docTitle + '</div>' +
      '<div class="meta"><div><strong>员工姓名：</strong>' + esc(hoCur.name) + '</div><div><strong>所属部门：</strong>' + esc(hoCur.department || '-') + '</div><div><strong>办理类型：</strong>' + (hoMode === 'offboard' ? '资产交接' : '资产领用') + '</div><div><strong>办理日期：</strong>' + esc(dt) + '</div></div>' +
      '<div class="sec-t">一、固定资产与设备交接明细（共 ' + picked.length + ' 项）</div>' +
      '<table><thead><tr><th style="width:36px;text-align:center;">序号</th><th style="width:125px;">资产编号</th><th style="width:76px;">分类</th><th>资产名称 / 品牌型号</th><th style="width:120px;">SN 序列号</th><th style="width:42px;text-align:center;">数量</th><th>配件 / 备注</th><th style="width:105px;text-align:center;">核验状态</th></tr></thead><tbody>' + rowsHtml + '</tbody></table>' +
      '<div class="sec-t">二、IT 与行政交接核对清单</div><div class="chk-grid">' + checksHtml + '</div>' +
      '<div class="sec-t">三、补充备注</div><div class="remark">' + esc(remark || '无') + '</div>' +
      '<div class="signs"><div class="sig" style="display:flex;justify-content:space-between;"><span>员工本人签字：</span><span style="margin-right:70px;">日期：</span></div><div class="sig" style="display:flex;justify-content:space-between;"><span>经办人签字：</span><span style="margin-right:70px;">日期：</span></div></div>' +
      '</body></html>');
    win.document.close();
    postAudit('入离职交接', '生成打印' + docTitle, hoCur.name + '（' + picked.length + ' 项设备，单号 ' + docNo + '）');
  }

  var hoSearch = document.getElementById('hoSearch');
  var hoSelect = document.getElementById('hoSelect');
  if (hoSearch) hoSearch.addEventListener('input', function(){ fillHoSelect(hoSearch.value); });
  if (hoSelect) hoSelect.addEventListener('change', function(){ loadHoDetail(hoSelect.value); });
  document.querySelectorAll('.v8-tab').forEach(function(b){
    b.addEventListener('click', function(){
      document.querySelectorAll('.v8-tab').forEach(function(x){ x.classList.remove('act'); });
      b.classList.add('act');
      hoMode = b.getAttribute('data-mode');
      renderHoChecks();
    });
  });
  var hoPrintBtn = document.getElementById('hoPrintBtn');
  if (hoPrintBtn) hoPrintBtn.addEventListener('click', printHandover);

  // 3. 备份与审计日志逻辑
  function loadBackups(){
    fetch('/api/backups/list?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (!d || !d.ok) return;
      var st = document.getElementById('bkStatus');
      if (st) st.textContent = '备份目录：' + d.dir + ' ｜ 当前共 ' + d.items.length + ' 个备份文件';
      var tb = document.getElementById('bkTb');
      if (!tb) return;
      tb.innerHTML = d.items.length ? d.items.map(function(b){
        return '<tr><td style="font-family:monospace;font-size:12.5px;">' + esc(b.filename) + '</td>' +
          '<td><span class="v8-pill ' + ((b.kind === '每日覆盖 DB' || b.kind === '每日自动 DB' || b.kind === '每周覆盖 Excel') ? 'dk' : '') + '">' + esc(b.kind) + '</span></td>' +
          '<td>' + fmtSize(b.size) + '</td><td>' + esc(b.mtime) + '</td>' +
          '<td><button type="button" class="v8-btn sm" data-bkdl="' + esc(b.filename) + '">下载</button> ' +
          '<button type="button" class="v8-btn sm dan" data-bkdel="' + esc(b.filename) + '">删</button></td></tr>';
      }).join('') : '<tr><td colspan="5" class="v8-empty">暂无备份，点击右上角「立即备份一次」</td></tr>';
    });
  }

  function loadAuditLogs(){
    var mod = (document.getElementById('auMod') && document.getElementById('auMod').value) || '';
    var kw = (document.getElementById('auKw') && document.getElementById('auKw').value) || '';
    fetch('/api/audit/logs?limit=500&module=' + encodeURIComponent(mod) + '&kw=' + encodeURIComponent(kw) + '&t=' + Date.now())
      .then(function(r){ return r.json(); })
      .then(function(d){
        var tb = document.getElementById('auTb');
        if (!tb || !d || !d.ok) return;
        tb.innerHTML = d.items.length ? d.items.map(function(x){
          return '<tr><td style="white-space:nowrap;font-size:12px;color:#4b5563;">' + esc(x.created_at) + '</td>' +
            '<td><strong>' + esc(x.display_name || x.username) + '</strong></td>' +
            '<td><span class="v8-pill">' + esc(x.module) + '</span></td>' +
            '<td>' + esc(x.action) + '</td>' +
            '<td style="font-size:12px;color:#4b5563;word-break:break-all;">' + esc(x.detail) + '</td>' +
            '<td style="font-family:monospace;font-size:12px;color:#6b7280;">' + esc(x.ip || '-') + '</td></tr>';
        }).join('') : '<tr><td colspan="6" class="v8-empty">暂无符合条件的操作日志</td></tr>';
      });
  }

  var bkNowBtn = document.getElementById('bkNowBtn');
  if (bkNowBtn) bkNowBtn.addEventListener('click', function(){
    bkNowBtn.disabled = true; bkNowBtn.textContent = '备份中...';
    fetch('/api/backups/now', { method:'POST' }).then(function(r){ return r.json(); }).then(function(d){
      bkNowBtn.disabled = false; bkNowBtn.textContent = '+ 立即备份 DB';
      if (d && d.ok) { loadBackups(); loadAuditLogs(); }
    });
  });
  var bkXlsBtn = document.getElementById('bkXlsBtn'); if (bkXlsBtn) bkXlsBtn.addEventListener('click', function(){ bkXlsBtn.disabled=true; bkXlsBtn.textContent='导出覆盖中...'; fetch('/api/backups/excel-now', {method:'POST'}).then(function(r){return r.json();}).then(function(d){ bkXlsBtn.disabled=false; bkXlsBtn.textContent='📊 立即覆盖备份资产 Excel'; if(d&&d.ok){ loadBackups(); loadAuditLogs(); } }); });
  var bkMkbBtn = document.getElementById('bkMkbBtn'); if (bkMkbBtn) bkMkbBtn.addEventListener('click', function(){ bkMkbBtn.disabled=true; bkMkbBtn.textContent='同步到 MaxKB 中...'; fetch('/api/maxkb/sync-assets', {method:'POST'}).then(function(r){return r.json();}).then(function(d){ bkMkbBtn.disabled=false; bkMkbBtn.textContent='🤖 同步资产到 AI 知识库'; if(d&&d.ok){ if(window.toast) toast('已同步 ' + d.asset_count + ' 条资产（' + d.segments + ' 个分段）到 MaxKB 知识库'); loadAuditLogs(); } else { alert((d&&d.error)||'同步失败'); } }).catch(function(e){ bkMkbBtn.disabled=false; bkMkbBtn.textContent='🤖 同步资产到 AI 知识库'; alert('同步失败：'+e); }); });
  var bkRefBtn = document.getElementById('bkRefBtn');
  if (bkRefBtn) bkRefBtn.addEventListener('click', loadBackups);
  var bkTb = document.getElementById('bkTb');
  if (bkTb) bkTb.addEventListener('click', function(e){
    var dl = e.target.closest('[data-bkdl]');
    if (dl) {
      var fn = dl.getAttribute('data-bkdl');
      fetch('/api/backups/download/' + encodeURIComponent(fn)).then(function(r){ return r.blob(); }).then(function(b){
        var u = URL.createObjectURL(b), a = document.createElement('a');
        a.href = u; a.download = fn; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function(){ URL.revokeObjectURL(u); }, 5000);
        loadAuditLogs();
      });
      return;
    }
    var del = e.target.closest('[data-bkdel]');
    if (del) {
      var fn2 = del.getAttribute('data-bkdel');
      if (!confirm('确定删除备份文件 ' + fn2 + ' 吗？')) return;
      fetch('/api/backups/delete', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({filename:fn2}) }).then(function(){ loadBackups(); loadAuditLogs(); });
    }
  });

  var auRefBtn = document.getElementById('auRefBtn');
  var auSearchBtn = document.getElementById('auSearchBtn');
  var auMod = document.getElementById('auMod');
  if (auRefBtn) auRefBtn.addEventListener('click', loadAuditLogs);
  if (auSearchBtn) auSearchBtn.addEventListener('click', loadAuditLogs);
  if (auMod) auMod.addEventListener('change', loadAuditLogs);

  var hoNavBtn = document.querySelector('button[data-v="handover"]');
  var auNavBtn = document.querySelector('button[data-v="audit"]');
  if (hoNavBtn) hoNavBtn.addEventListener('click', function(){ setTimeout(loadHoEmps, 30); });
  if (auNavBtn) auNavBtn.addEventListener('click', function(){ setTimeout(function(){ loadBackups(); loadAuditLogs(); }, 30); });
})();
</script>
<!--ITAdmin_V8_JS_END-->

<!--ITAdmin_V82_UX_START-->
<style id="v82-ux-css">
/* 桌面端左侧导航栏悬浮跟随页面滚动 */
@media (min-width: 769px) {
  html, body { overflow-x: clip !important; }
  #appShell, .app, .layout { overflow: visible !important; overflow-x: clip !important; }
  aside.side {
    position: sticky !important;
    top: 0 !important;
    height: 100vh !important;
    max-height: 100vh !important;
    overflow-y: auto !important;
    align-self: flex-start !important;
    flex-shrink: 0 !important;
  }
  aside.side::-webkit-scrollbar { width: 5px; }
  aside.side::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.18); border-radius: 99px; }
  aside.side::-webkit-scrollbar-track { background: transparent; }
}

/* 通用分页栏样式（黑白极简风） */
.itadmin-pager {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding: 12px 14px;
  margin-top: 8px;
  background: #f9fafb;
  border: 1px solid #e5e7eb;
  border-radius: 10px;
  font-size: 13px;
  color: #374151;
}
.itadmin-pager-info { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.itadmin-pager-size {
  border: 1px solid #d1d5db;
  background: #fff;
  color: #111;
  border-radius: 7px;
  padding: 4px 8px;
  font-size: 12.5px;
  cursor: pointer;
}
.itadmin-pager-btns { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.itadmin-pg-btn {
  appearance: none;
  border: 1px solid #d1d5db;
  background: #fff;
  color: #111;
  border-radius: 7px;
  padding: 5px 11px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  min-height: 30px;
}
.itadmin-pg-btn:hover:not(:disabled) { background: #111; color: #fff; border-color: #111; }
.itadmin-pg-btn.cur { background: #111; color: #fff; border-color: #111; }
.itadmin-pg-btn:disabled { opacity: 0.4; cursor: not-allowed; }
@media (max-width: 768px) {
  .itadmin-pager { flex-direction: column; align-items: stretch; }
  .itadmin-pager-btns { justify-content: center; }
}
</style>

<script id="v82-ux-js">
(function(){
  function attachPager(tbody, defaultSize) {
    if (!tbody || tbody.dataset.pagerAttached) return;
    var table = tbody.closest('table');
    if (!table) return;
    tbody.dataset.pagerAttached = '1';

    var wrap = table.closest('.tbl-wrap, .v8-tbl-wrap, .card') || table.parentElement;
    var bar = document.createElement('div');
    bar.className = 'itadmin-pager';
    bar.style.display = 'none';
    if (wrap && wrap.parentElement && (wrap.classList.contains('tbl-wrap') || wrap.classList.contains('v8-tbl-wrap'))) {
      wrap.parentElement.insertBefore(bar, wrap.nextSibling);
    } else {
      table.parentElement.insertBefore(bar, table.nextSibling);
    }

    var state = { page: 1, size: defaultSize || 20 };

    function getRealRows() {
      var trs = Array.prototype.slice.call(tbody.querySelectorAll(':scope > tr'));
      if (trs.length === 1 && trs[0].querySelector('td[colspan]')) return [];
      return trs;
    }

    function render(resetScroll) {
      var rows = getRealRows();
      var total = rows.length;
      if (total <= 0) {
        bar.style.display = 'none';
        return;
      }
      var pages = Math.max(1, Math.ceil(total / state.size));
      if (state.page > pages) state.page = pages;
      if (state.page < 1) state.page = 1;

      var start = (state.page - 1) * state.size;
      var end = start + state.size;
      for (var i = 0; i < total; i++) {
        rows[i].style.display = (i >= start && i < end) ? '' : 'none';
      }

      bar.style.display = 'flex';
      var showStart = start + 1;
      var showEnd = Math.min(end, total);

      var btnsHtml = '';
      btnsHtml += '<button type="button" class="itadmin-pg-btn" data-pg="1" ' + (state.page <= 1 ? 'disabled' : '') + '>首页</button>';
      btnsHtml += '<button type="button" class="itadmin-pg-btn" data-pg="' + (state.page - 1) + '" ' + (state.page <= 1 ? 'disabled' : '') + '>上一页</button>';

      var pFrom = Math.max(1, state.page - 2);
      var pTo = Math.min(pages, pFrom + 4);
      if (pTo - pFrom < 4) pFrom = Math.max(1, pTo - 4);
      for (var p = pFrom; p <= pTo; p++) {
        btnsHtml += '<button type="button" class="itadmin-pg-btn ' + (p === state.page ? 'cur' : '') + '" data-pg="' + p + '">' + p + '</button>';
      }

      btnsHtml += '<button type="button" class="itadmin-pg-btn" data-pg="' + (state.page + 1) + '" ' + (state.page >= pages ? 'disabled' : '') + '>下一页</button>';
      btnsHtml += '<button type="button" class="itadmin-pg-btn" data-pg="' + pages + '" ' + (state.page >= pages ? 'disabled' : '') + '>末页</button>';

      bar.innerHTML =
        '<div class="itadmin-pager-info">' +
          '<span>共 <strong>' + total + '</strong> 条 · 显示第 ' + showStart + '–' + showEnd + ' 条 · 第 <strong>' + state.page + '</strong> / ' + pages + ' 页</span>' +
          '<select class="itadmin-pager-size">' +
            [10, 15, 20, 50, 100].map(function(sz){
              return '<option value="' + sz + '" ' + (state.size === sz ? 'selected' : '') + '>每页 ' + sz + ' 条</option>';
            }).join('') +
          '</select>' +
        '</div>' +
        '<div class="itadmin-pager-btns">' + btnsHtml + '</div>';

      if (resetScroll) {
        var rect = table.getBoundingClientRect();
        if (rect.top < 0 || rect.top > window.innerHeight * 0.6) {
          table.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }
    }

    bar.addEventListener('click', function(e) {
      var b = e.target.closest('[data-pg]');
      if (!b || b.disabled) return;
      state.page = parseInt(b.getAttribute('data-pg'), 10) || 1;
      render(true);
    });
    bar.addEventListener('change', function(e) {
      if (e.target.classList.contains('itadmin-pager-size')) {
        state.size = parseInt(e.target.value, 10) || 20;
        state.page = 1;
        render(true);
      }
    });

    var mo = new MutationObserver(function() {
      state.page = 1;
      render(false);
    });
    mo.observe(tbody, { childList: true });
    render(false);
  }

  function initAllPagers() {
    // 精准绑定全站所有长列表表格
    var targets = [
      { sel: '#atb', size: 20 },           // IT资产 & 行政资产列表
      { sel: '#auTb', size: 20 },          // 系统操作审计日志
      { sel: '#bkTb', size: 10 },          // 数据库与Excel备份列表
      { sel: '#deptb', size: 20 },         // 折旧计算报表
      { sel: '#invItemsTb', size: 20 },    // 资产盘点明细
      { sel: '#v-hist tbody', size: 20 },  // 流转变更记录
      { sel: '#v-roster tbody', size: 20 },
      { sel: '#hcDoorTb', size: 10 },
      { sel: '#conTb', size: 20 },
      { sel: '#conLogTb', size: 20 } // 特殊/自备名单
    ];
    for (var i = 0; i < targets.length; i++) {
      var el = document.querySelector(targets[i].sel);
      if (el) attachPager(el, targets[i].size);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAllPagers);
  } else {
    initAllPagers();
  }
  setTimeout(initAllPagers, 400);
})();
</script>
<!--ITAdmin_V82_UX_END-->

<!--ITAdmin_V83_SCHED_JS_START-->
<script id="v83-sched-js">
(function(){
  var card = document.getElementById('netSchedCard');
  if (!card) return;

  function loadSchedCfg() {
    fetch('/api/net/sched-config?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (!d || !d.ok || !d.cfg) return;
      var c = d.cfg;
      document.getElementById('nsEnabled').checked = !!c.enabled;
      document.getElementById('nsTime').value = c.run_time || '09:30';
      document.getElementById('nsSendMail').checked = !!c.send_mail;
      document.getElementById('nsOnlyAlert').checked = !!c.only_on_alert;
      document.getElementById('nsTo').value = c.to_emails || '';
      var wds = (c.weekdays || '').split(',');
      document.querySelectorAll('.ns-wd').forEach(function(cb){ cb.checked = wds.indexOf(cb.value) !== -1; });
      var nowEl = document.getElementById('nsNowCn');
      if (nowEl && c.now_cn) nowEl.textContent = '北京时间：' + c.now_cn;
      var st = document.getElementById('nsStatus');
      if (st) {
        st.textContent = c.last_run_at
          ? ('上次定时巡检：' + c.last_run_at + ' ｜ ' + (c.last_summary || '') + ' ｜ 邮件：' + (c.last_mail_status || '-'))
          : '尚未执行过定时巡检日报（启用并保存后，将在设定时间按北京时间自动运行）';
      }
    }).catch(function(){});
  }

  document.getElementById('nsSaveBtn').addEventListener('click', function(){
    var wds = [];
    document.querySelectorAll('.ns-wd:checked').forEach(function(cb){ wds.push(cb.value); });
    var payload = {
      enabled: document.getElementById('nsEnabled').checked ? 1 : 0,
      weekdays: wds.join(','),
      run_time: document.getElementById('nsTime').value || '09:30',
      send_mail: document.getElementById('nsSendMail').checked ? 1 : 0,
      only_on_alert: document.getElementById('nsOnlyAlert').checked ? 1 : 0,
      to_emails: document.getElementById('nsTo').value.trim()
    };
    fetch('/api/net/sched-config', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) })
      .then(function(r){ return r.json(); })
      .then(function(d){
        if (d && d.ok) {
          if (window.toast) window.toast('定时巡检设置已保存'); else alert('定时巡检设置已保存');
          loadSchedCfg();
        }
      });
  });

  document.getElementById('nsRunNowBtn').addEventListener('click', function(){
    var btn = document.getElementById('nsRunNowBtn');
    btn.disabled = true; btn.textContent = '正在全网巡检并发送日报...';
    fetch('/api/net/sched-run-now?to=' + encodeURIComponent((document.getElementById('nsTo').value || '').trim()), { method:'POST' })
      .then(function(r){ return r.json(); })
      .then(function(d){
        btn.disabled = false; btn.textContent = '⚡ 立即巡检并发送日报';
        if (d && d.ok) {
          alert('巡检完成！\\n\\n摘要：' + d.summary + '\\n邮件状态：' + d.mail_status);
          loadSchedCfg();
        } else {
          alert('执行失败：' + ((d && d.error) || '请检查网络'));
        }
      }).catch(function(){
        btn.disabled = false; btn.textContent = '⚡ 立即巡检并发送日报';
        alert('执行超时或网络异常');
      });
  });

  /*__v9HookMainInspect*/ var allNetBtns = document.querySelectorAll('#v-net_check button'); for (var bi = 0; bi < allNetBtns.length; bi++) { if ((allNetBtns[bi].innerText || '').indexOf('一键全网巡检') !== -1) { allNetBtns[bi].addEventListener('click', function(){ if (!runBtn.disabled) runBtn.click(); }); } }
  var netNavBtn = document.querySelector('button[data-v="net_check"]');
  if (netNavBtn) netNavBtn.addEventListener('click', function(){ setTimeout(loadSchedCfg, 60); });
  setTimeout(loadSchedCfg, 600);
})();
</script>
<!--ITAdmin_V83_SCHED_JS_END-->

<!--ITAdmin_V9_DEEP_JS_START-->
<script id="v9-deep-js">
(function(){
  var runBtn = document.getElementById('v9RunDeepBtn');
  var nasBtn = document.getElementById('v9NasBtn');
  if (!runBtn) return;

  function esc(s){ return String(s === undefined || s === null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

  function renderTraffic(tr){
    var tb = document.getElementById('v9TrTb'), sum = document.getElementById('v9TrSum');
    if (!tb || !tr) return;
    if (!tr.ok) {
      tb.innerHTML = '<tr><td colspan="8" class="muted" style="text-align:center;padding:16px;color:#b91c1c;">采集失败：' + esc(tr.error) + '</td></tr>';
      return;
    }
    if (sum) sum.textContent = '双 WAN 出口合计：入向 ' + tr.wan_in_mbps + ' Mbps / 出向 ' + tr.wan_out_mbps + ' Mbps（' + (tr.checked_at || '') + '）';
    var maxRate = 1;
    (tr.interfaces || []).forEach(function(x){ maxRate = Math.max(maxRate, x.in_mbps || 0, x.out_mbps || 0); });
    tb.innerHTML = (tr.interfaces || []).map(function(i){
      var wpIn = Math.min(100, Math.round((i.in_mbps || 0) * 100 / maxRate));
      var wpOut = Math.min(100, Math.round((i.out_mbps || 0) * 100 / maxRate));
      var stBadge = i.status === 'UP' ? '<span style="background:#111;color:#fff;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;">UP</span>' : '<span style="background:#fee2e2;color:#b91c1c;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;">' + esc(i.status) + '</span>';
      return '<tr><td><strong>' + esc(i.name) + '</strong><div style="font-size:11.5px;color:#6b7280;">' + esc(i.alias) + '</div></td>' +
        '<td><strong>' + i.in_mbps + ' Mbps</strong><div class="v9-bar"><i style="width:' + wpIn + '%"></i></div></td>' +
        '<td><strong>' + i.out_mbps + ' Mbps</strong><div class="v9-bar"><i class="out" style="width:' + wpOut + '%"></i></div></td>' +
        '<td>' + esc(i.in_util) + ' / ' + esc(i.out_util) + '</td>' +
        '<td style="font-size:12px;">' + esc(i.in_peak) + ' / ' + esc(i.out_peak) + '</td>' +
        '<td style="font-size:12px;">' + esc(i.in_total) + ' / ' + esc(i.out_total) + '</td>' +
        '<td>' + i.errors + '</td><td>' + stBadge + '</td></tr>';
    }).join('');
  }

  function renderApFloors(ap){
    var tb = document.getElementById('v9ApTb'), sum = document.getElementById('v9ApSum'), ft = document.getElementById('v9ApFoot');
    if (!tb || !ap) return;
    if (!ap.ok) {
      tb.innerHTML = '<tr><td colspan="4" class="muted" style="text-align:center;padding:16px;color:#b91c1c;">采集失败：' + esc(ap.error) + '</td></tr>';
      return;
    }
    if (sum) sum.textContent = '总计 ' + ap.total + ' 台（正常 ' + ap.normal + ' / 异常 ' + ap.fault + '）· 终端 ' + ap.sta_total;
    tb.innerHTML = (ap.floors || []).length ? ap.floors.map(function(f){
      return '<tr><td><strong>' + esc(f.floor) + '</strong></td>' +
        '<td><strong>' + f.ap_count + '</strong> 台' + (f.fault > 0 ? ' <span style="color:#b91c1c;font-size:12px;">(异常' + f.fault + ')</span>' : '') + '</td>' +
        '<td>' + f.pct + '%<div class="v9-bar"><i style="width:' + Math.min(100, f.pct) + '%"></i></div></td>' +
        '<td><strong>' + f.sta + '</strong> 台</td></tr>';
    }).join('') : '<tr><td colspan="4" class="muted" style="text-align:center;padding:14px;">未解析到楼层分组明细</td></tr>';
    if (ft) {
      var parts = ['全楼在线终端：' + ap.sta_total + ' 台'];
      if (ap.avg_rssi !== null && ap.avg_rssi !== undefined) parts.push('平均 RSSI：' + ap.avg_rssi + ' dBm（弱信号 ' + ap.weak_sta + ' 个）');
      if (ap.poe_low > 0) parts.push('PoE 供电不足标记(P)：' + ap.poe_low + ' 台');
      ft.textContent = parts.join(' ｜ ');
    }
  }

  function renderDevStatus(ds){
    var tb = document.getElementById('v9DevTb'), at = document.getElementById('v9DevAt');
    if (!tb || !ds) return;
    if (at && ds.checked_at) at.textContent = ds.checked_at;
    if (!ds.devices || !ds.devices.length) {
      tb.innerHTML = '<tr><td colspan="5" class="muted" style="text-align:center;padding:14px;">' + esc((ds.errors || []).join('；') || '未获取到设备运行状态') + '</td></tr>';
      return;
    }
    tb.innerHTML = ds.devices.map(function(d){
      return '<tr><td><strong>' + esc(d.name) + '</strong><div style="font-size:11.5px;color:#6b7280;font-family:monospace;">' + esc(d.ip) + '</div></td>' +
        '<td style="font-size:12px;"><strong>' + esc(d.model) + '</strong><div style="color:#6b7280;">' + esc(d.version) + '</div></td>' +
        '<td style="font-size:12px;">' + esc(d.uptime) + '</td>' +
        '<td style="font-size:12.5px;">CPU <strong>' + esc(d.cpu) + '</strong>' + (d.dp_cpu ? ' (转发' + esc(d.dp_cpu) + ')' : '') + ' / 内存 <strong>' + esc(d.memory) + '</strong></td>' +
        '<td style="font-size:12px;">' + esc(d.dev_time) + '<div style="color:#6b7280;">偏差 ' + esc(d.drift) + '</div></td></tr>';
    }).join('');
  }

  function renderNas(n){
    var box = document.getElementById('v9NasBox');
    if (!box || !n) return;
    var badge = n.online
      ? '<span style="background:#111;color:#fff;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;">正常在线 · ' + n.ms + ' ms</span>'
      : '<span style="background:#fee2e2;color:#b91c1c;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;">离线 (' + esc(n.error) + ')</span>';
    var diskHtml = '';
    if (n.disk && n.disk.total_tb) {
      diskHtml = '<div style="margin-top:10px;font-size:12.5px;color:#4b5563;">挂载存储卷：已用 <strong>' + n.disk.used_gb + ' GB</strong> / 总计 ' + n.disk.total_tb + ' TB（可用 ' + n.disk.free_tb + ' TB · ' + n.disk.pct + '%）<div class="v9-bar" style="height:7px;"><i style="width:' + Math.min(100, n.disk.pct) + '%"></i></div></div>';
    }
    box.innerHTML = '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;"><div><strong>' + esc(n.name) + '</strong> <span style="font-size:12px;color:#6b7280;font-family:monospace;">' + esc(n.ip) + ':' + n.port + ' · SN ' + esc(n.sn) + '</span></div>' + badge + '</div>' + diskHtml;
  }

  runBtn.addEventListener('click', function(){
    runBtn.disabled = true; runBtn.textContent = '正在只读 SSH 采集流量与设备状态（约 5 秒）...';
    fetch('/api/net/deep-inspect?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      runBtn.disabled = false; runBtn.textContent = '刷新深度数据';
      if (d && d.ok) {
        renderTraffic(d.traffic);
        renderApFloors(d.ap_floors);
        renderDevStatus(d.dev_status);
        renderNas(d.nas);
      }
    }).catch(function(){
      runBtn.disabled = false; runBtn.textContent = '刷新深度数据';
    });
  });

  if (nasBtn) nasBtn.addEventListener('click', function(){
    nasBtn.disabled = true; nasBtn.textContent = '检测中...';
    fetch('/api/net/nas-status?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      nasBtn.disabled = false; nasBtn.textContent = '检测 NAS 在线';
      if (d && d.ok) renderNas(d);
    }).catch(function(){ nasBtn.disabled = false; nasBtn.textContent = '检测 NAS 在线'; });
  });

  function loadDeepCache(){
    fetch('/api/net/deep-cache?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (!d || !d.ok || !d.cache) return;
      if (d.cache.traffic) renderTraffic(d.cache.traffic);
      if (d.cache.ap_floors) renderApFloors(d.cache.ap_floors);
      if (d.cache.dev_status) renderDevStatus(d.cache.dev_status);
      if (d.cache.nas) renderNas(d.cache.nas);
    }).catch(function(){});
  }

  /*__v9HookMainInspect*/ var allNetBtns = document.querySelectorAll('#v-net_check button'); for (var bi = 0; bi < allNetBtns.length; bi++) { if ((allNetBtns[bi].innerText || '').indexOf('一键全网巡检') !== -1) { allNetBtns[bi].addEventListener('click', function(){ if (!runBtn.disabled) runBtn.click(); }); } }
  var netNavBtn = document.querySelector('button[data-v="net_check"]');
  if (netNavBtn) netNavBtn.addEventListener('click', function(){ setTimeout(loadDeepCache, 80); });
  /*__v9ReorderV92*/
  function reorderNetCheckCards(){
    var sec = document.getElementById('v-net_check');
    if (!sec) return;
    var schedCard = document.getElementById('netSchedCard');
    var trafficCard = document.getElementById('v9TrafficCard');
    var devCard = document.getElementById('v9DevCard');
    var apCard = document.getElementById('v9ApCard');
    var nasCard = document.getElementById('v9NasCard');
    var apScanSlot = document.getElementById('v9ApScanSlot');

    var topCard = null, kpiRow = null, coreSwRow = null, coreCard = null, swCard = null, prnCard = null, apScanCard = null, doorCard = null;
    var kids = Array.prototype.slice.call(sec.children);
    for (var i = 0; i < kids.length; i++) {
      var el = kids[i];
      if (el.tagName === 'STYLE') continue;
      var txt = el.innerText || '';
      if (!trafficCard && txt.indexOf('接口流量占用') !== -1) { trafficCard = el; continue; }
      if (!devCard && txt.indexOf('防火墙与无线 AC 运行状态') !== -1) { devCard = el; continue; }
      if (!apCard && txt.indexOf('AP 分楼层工作状态') !== -1) { apCard = el; continue; }
      if (!nasCard && txt.indexOf('NAS 运行状况') !== -1) { nasCard = el; continue; }
      if (el === schedCard || el === trafficCard || el === devCard || el === apCard || el === nasCard) continue;

      if (txt.indexOf('全网一键只读巡检') !== -1) { topCard = el; }
      else if (txt.indexOf('全网设备在线率') !== -1) { kpiRow = el; }
      else if (txt.indexOf('门禁设备实时在线状态') !== -1) { doorCard = el; }
      else if (txt.indexOf('核心骨干') !== -1 && txt.indexOf('接入交换机') !== -1) { coreSwRow = el; }
      else if (txt.indexOf('网络打印机实时状态') !== -1 && txt.indexOf('无线 AP 在线扫描明细') !== -1) {
        var subCards = el.querySelectorAll(':scope > .card');
        if (subCards.length >= 2) { prnCard = subCards[0]; apScanCard = subCards[1]; el.style.display = 'none'; }
        else { prnCard = el; }
      }
      else if (txt.indexOf('核心骨干') !== -1) { coreCard = el; }
      else if (txt.indexOf('接入交换机') !== -1) { swCard = el; }
      else if (txt.indexOf('网络打印机实时状态') !== -1) { prnCard = el; }
      else if (txt.indexOf('无线 AP 在线扫描明细') !== -1) { apScanCard = el; }
    }

    if (apScanCard && apScanSlot && !apScanSlot.hasChildNodes()) {
      apScanCard.style.boxShadow = 'none';
      apScanCard.style.border = 'none';
      apScanCard.style.padding = '0';
      apScanCard.style.margin = '0';
      apScanSlot.appendChild(apScanCard);
    }

    if (topCard) topCard.style.marginBottom = '12px';
    if (kpiRow) kpiRow.style.marginBottom = '16px';
    if (prnCard) prnCard.style.marginBottom = '16px';
    if (nasCard) nasCard.style.marginBottom = '16px';

    // 倒序 insertBefore 到容器最顶部，保证 100% 严格按此顺序置顶
    var ordered = [topCard, kpiRow, schedCard, trafficCard, devCard, coreSwRow, coreCard, swCard, apCard, prnCard, nasCard, doorCard];
    for (var j = ordered.length - 1; j >= 0; j--) {
      if (ordered[j]) sec.insertBefore(ordered[j], sec.firstChild);
    }
  }
  reorderNetCheckCards();
  setTimeout(loadDeepCache, 700);
})();
</script>
<!--ITAdmin_V9_DEEP_JS_END-->

<!--ITAdmin_V93_HEALTH_START-->
<style id="v93-health-css">
#v93HealthBar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;padding:12px 16px;margin-bottom:14px;border-radius:12px;border:1px solid #e5e7eb;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,0.03);}
#v93HealthBar.ok{border-left:4px solid #16a34a;background:#f0fdf4;border-color:#bbf7d0;}
#v93HealthBar.warn{border-left:4px solid #d97706;background:#fffbeb;border-color:#fde68a;}
#v93HealthBar.bad{border-left:4px solid #dc2626;background:#fef2f2;border-color:#fecaca;}
.v93-score{font-size:28px;font-weight:800;line-height:1;font-variant-numeric:tabular-nums;}
.v93-score small{font-size:12px;font-weight:500;color:#6b7280;margin-left:2px;}
</style>
<script id="v93-health-js">
(function(){
  var sec = document.getElementById('v-net_check');
  if (!sec) return;

  var bar = document.createElement('div');
  bar.id = 'v93HealthBar';
  bar.innerHTML = '<div><strong id="v93Verdict" style="font-size:14px;color:#111;">🩺 巡检健康度：待巡检</strong><div id="v93Reasons" style="font-size:12.5px;color:#6b7280;margin-top:3px;">点击上方「一键全网巡检 + 测速」后自动综合评分（满分 100 分）</div></div><div class="v93-score" id="v93Score">--<small>/100</small></div>';

  // 插到最顶部「一键巡检」卡片正下方
  function placeHealthBar(){
    var kids = Array.prototype.slice.call(sec.children);
    var topCard = null;
    for (var i = 0; i < kids.length; i++) {
      if ((kids[i].innerText || '').indexOf('全网一键只读巡检') !== -1) { topCard = kids[i]; break; }
    }
    if (topCard && topCard.nextSibling !== bar) {
      sec.insertBefore(bar, topCard.nextSibling);
    }
  }

  var state = { ap: null, traffic: null, dev: null, nas: null };

  // 将 AC 实时获取的 AP 数量同步到顶部 KPI 卡片（覆盖固定 61）
  function syncApKpi(ap){
    if (!ap || !ap.ok || !ap.total) return;
    var cards = sec.querySelectorAll('.kpi, .card');
    for (var i = 0; i < cards.length; i++) {
      var t = cards[i].innerText || '';
      if (t.indexOf('无线 AP 在线检测') !== -1) {
        var bEl = null; cards[i].querySelectorAll('b, .v, .num, .kv, div').forEach(function(el){ if(!bEl && el.children.length===0 && /\d+\s*\/\s*\d+\s*台/.test((el.textContent||'').trim())) bEl = el; });
        if (bEl) bEl.textContent = ap.normal + ' / ' + ap.total + ' 台';
        var subEls = cards[i].querySelectorAll('small, .sub, .muted, div');
        var flTxt = (ap.floors || []).map(function(f){ return f.floor + '×' + f.ap_count; }).join(' · ');
        for (var j = subEls.length - 1; j >= 0; j--) {
          var st = (subEls[j].innerText || '').trim();
          if (st.indexOf('实测在线') !== -1 || st.indexOf('5F×') !== -1 || st.indexOf('1F&2F×') !== -1) {
            subEls[j].textContent = 'AC 实时统计：' + (flTxt || ('共 ' + ap.total + ' 台')) + ' · 终端 ' + ap.sta_total + ' 台';
            break;
          }
        }
        break;
      }
    }
  }

  function recalcHealth(){
    var score = 100;
    var issues = [];
    var hasAny = false;

    // 1. 网络与打印机在线率（从顶部 KPI 文本实时读取）
    var secTxt = sec.innerText || '';
    var mNet = secTxt.match(/全网设备在线率[\s\S]{0,30}?(\d+)\s*\/\s*(\d+)/);
    if (mNet) {
      hasAny = true;
      var on = parseInt(mNet[1], 10), tot = parseInt(mNet[2], 10);
      if (tot > 0 && on < tot) {
        var off = tot - on;
        score -= off * 15;
        issues.push(off + ' 台网络/打印机离线');
      }
    }

    // 2. AP 实时异常数
    if (state.ap && state.ap.ok) {
      hasAny = true;
      if (state.ap.fault > 0) {
        score -= state.ap.fault * 10;
        issues.push(state.ap.fault + ' 台无线 AP 异常');
      }
    }

    // 3. 双 WAN 线路状态
    if (state.traffic && state.traffic.ok) {
      hasAny = true;
      (state.traffic.interfaces || []).forEach(function(it){
        if (it.status && it.status !== 'UP') {
          score -= 15;
          issues.push(it.name + '(' + it.alias + ') 状态 ' + it.status);
        }
      });
    }

    // 4. 防火墙 / AC CPU 负载
    if (state.dev && state.dev.devices) {
      hasAny = true;
      state.dev.devices.forEach(function(d){
        var cv = parseFloat(String(d.cpu || '').replace('%', ''));
        if (!isNaN(cv) && cv >= 80) {
          score -= 10;
          issues.push(d.name + ' CPU 偏高 (' + d.cpu + ')');
        }
      });
    }

    // 5. NAS 在线状态
    if (state.nas && state.nas.ok) {
      hasAny = true;
      if (!state.nas.online) {
        score -= 20;
        issues.push('UGOS Pro NAS 离线');
      }
    }

    // 6. 门禁在线状态
    var doorSum = document.getElementById('hcDoorSum');
    if (doorSum) {
      var mD = (doorSum.innerText || '').match(/(\d+)\s*\/\s*(\d+)/);
      if (mD) {
        hasAny = true;
        var don = parseInt(mD[1], 10), dtot = parseInt(mD[2], 10);
        if (dtot > 0 && don < dtot) {
          var doff = dtot - don;
          score -= doff * 5;
          issues.push(doff + ' 台门禁离线');
        }
      }
    }

    if (!hasAny) return;
    score = Math.max(0, Math.min(100, score));
    var cls = score >= 90 ? 'hb-ok' : (score >= 75 ? 'hb-warn' : 'hb-bad');
    var label = score >= 90 ? '🟢 优秀 · 全网运行健康' : (score >= 75 ? '🟡 良好 · 存在少量关注项' : '🔴 需关注 · 发现异常设备');
    bar.className = cls;
    document.getElementById('v93Score').innerHTML = score + '<small>/100 健康度</small>';
    document.getElementById('v93Verdict').textContent = label;
    document.getElementById('v93Reasons').textContent = issues.length ? ('关注项：' + issues.join(' ｜ ')) : '核心网络、双 WAN、无线 AP、打印机、NAS 与门禁全部正常在线，无异常告警';
  }

  // 劫持 fetch 监听深度巡检和普通巡检返回，实时同步 AP KPI 与健康度评分
  var origFetch = window.fetch;
  window.fetch = function(){
    var url = typeof arguments[0] === 'string' ? arguments[0] : (arguments[0] && arguments[0].url) || '';
    var p = origFetch.apply(this, arguments);
    if (url.indexOf('/api/net/') !== -1) {
      p.then(function(res){
        try {
          res.clone().json().then(function(d){
            if (!d) return;
            if (url.indexOf('/api/net/deep-inspect') !== -1 && d.ok) {
              state.ap = d.ap_floors; state.traffic = d.traffic; state.dev = d.dev_status; state.nas = d.nas;
              syncApKpi(state.ap);
            } else if (url.indexOf('/api/net/deep-cache') !== -1 && d.ok && d.cache) {
              state.ap = d.cache.ap_floors; state.traffic = d.cache.traffic; state.dev = d.cache.dev_status; state.nas = d.cache.nas;
              syncApKpi(state.ap);
            } else if (url.indexOf('/api/net/nas-status') !== -1 && d.ok) {
              state.nas = d;
            }
            setTimeout(function(){ syncApKpi(state.ap); recalcHealth(); }, 180); setTimeout(function(){ syncApKpi(state.ap); recalcHealth(); }, 1200);
          }).catch(function(){});
        } catch(e){}
      }).catch(function(){});
    }
    return p;
  };

  setTimeout(placeHealthBar, 250);
  setTimeout(function(){ placeHealthBar(); recalcHealth(); }, 1100);
})();
</script>
<!--ITAdmin_V93_HEALTH_END-->

<!--ITAdmin_V94_DASH_HEALTH_START-->
<style id="v94-dash-css">
#v94DashHealth{grid-column:span 2;cursor:pointer;position:relative;}
#v94DashHealth .v94-badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700;vertical-align:middle;margin-left:8px;}
#v94DashHealth .v94-badge.ok{background:#dcfce7;color:#166534;}
#v94DashHealth .v94-badge.warn{background:#fef3c7;color:#92400e;}
#v94DashHealth .v94-badge.bad{background:#fee2e2;color:#991b1b;}
#v94DashHealth .v94-badge.wait{background:#f3f4f6;color:#4b5563;}
@media(max-width:768px){#v94DashHealth{grid-column:span 2;}}
</style>
<script id="v94-dash-js">
(function(){
  var kpis = document.getElementById('kpis');
  if (!kpis) return;
  var deepCache = null;

  function fetchDeepForDash(cb){
    fetch('/api/net/deep-cache?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (d && d.ok && d.cache) deepCache = d.cache;
      if (cb) cb();
    }).catch(function(){ if (cb) cb(); });
  }

  function mergeDashHealth(){
    if (kpis.querySelector('#v94DashHealth')) return;
    var kids = Array.prototype.slice.call(kpis.children);
    var netCard = null, doorCard = null;
    for (var i = 0; i < kids.length; i++) {
      var t = kids[i].innerText || '';
      if (t.indexOf('IT 网络与打印机') !== -1) netCard = kids[i];
      else if (t.indexOf('门禁设备在线') !== -1) doorCard = kids[i];
    }
    if (!netCard || !doorCard) return;

    var netTxt = netCard.innerText || '';
    var doorTxt = doorCard.innerText || '';
    var origNetBtn = netCard.querySelector('button');
    var origDoorBtn = doorCard.querySelector('button');
    var origNetOnClick = origNetBtn ? origNetBtn.getAttribute('onclick') : '';
    var origDoorOnClick = origDoorBtn ? origDoorBtn.getAttribute('onclick') : '';

    var mNet = netTxt.match(/(\d+)\s*\/\s*(\d+)\s*在线/);
    var mDoor = doorTxt.match(/(\d+)\s*\/\s*(\d+)\s*在线/);
    var mAp = netTxt.match(/AP\s+(\d+)\s*\/\s*(\d+)/);
    var mSpd = netTxt.match(/([\d.]+)\s*Mbps/);

    var score = 100, hasData = false, issues = [], parts = [];
    if (mNet) {
      hasData = true;
      var non = parseInt(mNet[1], 10), ntot = parseInt(mNet[2], 10);
      parts.push('网络 ' + non + '/' + ntot);
      if (ntot > 0 && non < ntot) { score -= (ntot - non) * 15; issues.push((ntot - non) + '台网络离线'); }
    }
    if (deepCache && deepCache.ap_floors && deepCache.ap_floors.ok) {
      hasData = true;
      var ap = deepCache.ap_floors;
      parts.push('AP ' + ap.normal + '/' + ap.total);
      if (ap.fault > 0) { score -= ap.fault * 10; issues.push(ap.fault + '台AP异常'); }
    } else if (mAp) {
      parts.push('AP ' + mAp[1] + '/' + mAp[2]);
    }
    if (mDoor) {
      hasData = true;
      var don = parseInt(mDoor[1], 10), dtot = parseInt(mDoor[2], 10);
      parts.push('门禁 ' + don + '/' + dtot);
      if (dtot > 0 && don < dtot) { score -= (dtot - don) * 5; issues.push((dtot - don) + '台门禁离线'); }
    }
    if (deepCache && deepCache.traffic && deepCache.traffic.ok) {
      hasData = true;
      (deepCache.traffic.interfaces || []).forEach(function(it){
        if (it.status && it.status !== 'UP') { score -= 15; issues.push(it.name + ' ' + it.status); }
      });
    }
    if (deepCache && deepCache.nas && deepCache.nas.ok) {
      hasData = true;
      parts.push('NAS ' + (deepCache.nas.online ? '在线' : '离线'));
      if (!deepCache.nas.online) { score -= 20; issues.push('NAS离线'); }
    }
    if (mSpd) parts.push(mSpd[1] + ' Mbps');

    score = Math.max(0, Math.min(100, score));
    var badgeCls = !hasData ? 'wait' : (score >= 90 ? 'ok' : (score >= 75 ? 'warn' : 'bad'));
    var badgeTxt = !hasData ? '待巡检' : (score >= 90 ? '🟢 优秀' : (score >= 75 ? '🟡 良好' : '🔴 需关注'));
    var mainNum = hasData ? (score + ' <span style="font-size:15px;font-weight:500;color:#6b7280;">/ 100 分</span>') : '待巡检';
    var subLine = hasData ? (parts.join(' · ') + (issues.length ? (' ｜ 关注：' + issues.join('、')) : '')) : '点击右侧「刷新」获取全网、AP、NAS 与门禁综合健康度';

    var merged = document.createElement('div');
    merged.id = 'v94DashHealth';
    merged.className = netCard.className;
    merged.innerHTML =
      '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;">' +
        '<span style="font-size:12.5px;color:#6b7280;">🩺 IT 运维综合健康度（点击进巡检）</span>' +
        '<button type="button" class="btn sm" id="v94RefBtn" style="padding:3px 10px;font-size:12px;">🔄 刷新</button>' +
      '</div>' +
      '<div style="font-size:26px;font-weight:800;line-height:1.2;margin-bottom:6px;">' + mainNum + '<span class="v94-badge ' + badgeCls + '">' + badgeTxt + '</span></div>' +
      '<div style="font-size:12px;color:#6b7280;line-height:1.5;">' + subLine + '</div>';

    merged.addEventListener('click', function(e){
      if (e.target.closest('#v94RefBtn')) return;
      var nb = document.querySelector('button[data-v="net_check"]');
      if (nb) nb.click();
    });
    merged.querySelector('#v94RefBtn').addEventListener('click', function(e){
      e.stopPropagation();
      var b = e.currentTarget;
      b.disabled = true; b.textContent = '巡检中...';
      // 触发原有刷新 + 深度巡检刷新
      try { if (origNetOnClick) new Function(origNetOnClick)(); } catch(err){}
      try { if (origDoorOnClick) new Function(origDoorOnClick)(); } catch(err){}
      fetch('/api/net/deep-inspect?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
        if (d && d.ok) deepCache = d;
        var el = document.getElementById('v94DashHealth');
        if (el) el.remove();
        if (window.loadDash) window.loadDash();
      }).catch(function(){ b.disabled = false; b.textContent = '🔄 刷新'; });
    });

    netCard.style.display = 'none';
    doorCard.style.display = 'none';
    kpis.insertBefore(merged, netCard);
  }

  var mo = new MutationObserver(function(){
    setTimeout(mergeDashHealth, 40);
  });
  mo.observe(kpis, { childList: true });
  fetchDeepForDash(function(){
    var old = document.getElementById('v94DashHealth');
    if (old) old.remove();
    mergeDashHealth();
  });
})();
</script>
<!--ITAdmin_V94_DASH_HEALTH_END-->

<!--ITAdmin_V10_CON_JS_START-->
<div id="conModal" style="display:none;position:fixed;inset:0;z-index:9910;background:rgba(0,0,0,0.55);align-items:center;justify-content:center;padding:16px;">
  <div class="ga-dialog" style="max-width:600px;">
    <h3 id="conDlgTitle">新增耗材</h3>
    <input type="hidden" id="cf-id">
    <div class="ga-row-2">
      <div class="ga-field"><label>耗材归属 *</label>
        <select id="cf-dom" style="width:100%;border:1px solid #d1d5db;border-radius:8px;padding:9px 11px;font-size:14px;">
          <option value="IT耗材">💻 IT 耗材</option>
          <option value="行政耗材">📎 行政耗材</option>
        </select>
      </div>
      <div class="ga-field"><label>分类</label><input id="cf-cat" list="cf-cat-list" placeholder="如：打印机碳粉 / 办公文具"><datalist id="cf-cat-list"></datalist></div>
    </div>
    <div class="ga-row-2">
      <div class="ga-field"><label>耗材名称 *</label><input id="cf-name" placeholder="例如：富士施乐 C5570 黑色碳粉"></div>
      <div class="ga-field"><label>规格型号</label><input id="cf-spec" placeholder="例如：500张/包 或 CT202638"></div>
    </div>
    <div class="ga-row-2">
      <div class="ga-field"><label>当前库存数量</label><input id="cf-stock" type="number" min="0" value="0"></div>
      <div class="ga-field"><label>低库存预警阈值</label><input id="cf-min" type="number" min="0" value="5"></div>
    </div>
    <div class="ga-row-2">
      <div class="ga-field"><label>计量单位</label><input id="cf-unit" value="个" placeholder="个 / 支 / 盒 / 包 / 桶"></div>
      <div class="ga-field"><label>参考单价（元）</label><input id="cf-price" type="number" step="0.01" min="0" value="0"></div>
    </div>
    <div class="ga-row-2">
      <div class="ga-field"><label>存放位置</label><input id="cf-loc" placeholder="例如：1F 行政库 / B1 机房库"></div>
      <div class="ga-field"><label>供应商（选填）</label><input id="cf-sup" placeholder="例如：京东企业购"></div>
    </div>
    <div class="ga-field"><label>备注</label><input id="cf-notes" placeholder="选填"></div>
    <div class="ga-dlg-ft">
      <button type="button" class="ga-btn" id="conCancelBtn">取消</button>
      <button type="button" class="ga-btn pri" id="conSaveBtn">保存</button>
    </div>
  </div>
</div>

<div id="conAdjModal" style="display:none;position:fixed;inset:0;z-index:9920;background:rgba(0,0,0,0.55);align-items:center;justify-content:center;padding:16px;">
  <div class="ga-dialog" style="max-width:460px;">
    <h3 id="caTitle">耗材出入库</h3>
    <input type="hidden" id="ca-id"><input type="hidden" id="ca-op">
    <div id="caInfo" style="padding:10px 12px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;font-size:13px;margin-bottom:12px;"></div>
    <div class="ga-field"><label>数量 *</label><input id="ca-qty" type="number" min="1" value="1"></div>
    <div class="ga-row-2">
      <div class="ga-field"><label>领用人 / 经手人</label><input id="ca-person" placeholder="例如：张三"></div>
      <div class="ga-field"><label>所属部门</label><input id="ca-dept" placeholder="例如：技术研发中心"></div>
    </div>
    <div class="ga-field"><label>备注说明</label><input id="ca-notes" placeholder="例如：2F打印机更换 / 部门领用"></div>
    <div class="ga-dlg-ft">
      <button type="button" class="ga-btn" id="caCancelBtn">取消</button>
      <button type="button" class="ga-btn pri" id="caSaveBtn">确认提交</button>
    </div>
  </div>
</div>

<script id="v10-con-js">
(function(){
  var curDom = 'IT耗材', curSub = 'stock', conCache = [];
  var CAT_OPTS = {
    'IT耗材': ['打印机碳粉/硒鼓','网线/跳线/水晶头','扩展坞/转接头','键鼠/电池/外设','硬盘/U盘/存储','其他IT耗材'],
    '行政耗材': ['办公文具','打印纸（A4/A3）','桶装水/茶水耗材','纸抽/保洁用品','快递/包装耗材','其他行政耗材']
  };
  function esc(s){ return String(s === undefined || s === null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

  function fillCatDatalist(dom){
    var dl = document.getElementById('cf-cat-list');
    if (!dl) return;
    var arr = CAT_OPTS[dom] || CAT_OPTS['IT耗材'];
    dl.innerHTML = arr.map(function(x){ return '<option value="' + esc(x) + '">'; }).join('');
  }

  function loadConsumables(){
    var kw = (document.getElementById('conKw') && document.getElementById('conKw').value) || '';
    var low = (document.getElementById('conLowChk') && document.getElementById('conLowChk').checked) ? 1 : 0;
    fetch('/api/consumables?domain=' + encodeURIComponent(curDom) + '&kw=' + encodeURIComponent(kw) + '&low_only=' + low + '&t=' + Date.now())
      .then(function(r){ return r.json(); }).then(function(d){
        if (!d || !d.ok) return;
        conCache = d.items || [];
        var s = d.summary || {};
        var kbox = document.getElementById('conKpis');
        if (kbox) {
          kbox.innerHTML =
            '<div class="v8-card" style="padding:14px 16px;"><div style="font-size:12px;color:#6b7280;">💻 IT 耗材种类</div><div style="font-size:24px;font-weight:800;margin:4px 0;">' + (s.it_cnt || 0) + ' <span style="font-size:12px;font-weight:400;color:#6b7280;">种</span></div><div style="font-size:12px;color:#6b7280;">低库存预警 ' + (s.it_low || 0) + ' 项</div></div>' +
            '<div class="v8-card" style="padding:14px 16px;"><div style="font-size:12px;color:#6b7280;">📎 行政耗材种类</div><div style="font-size:24px;font-weight:800;margin:4px 0;">' + (s.adm_cnt || 0) + ' <span style="font-size:12px;font-weight:400;color:#6b7280;">种</span></div><div style="font-size:12px;color:#6b7280;">低库存预警 ' + (s.adm_low || 0) + ' 项</div></div>' +
            '<div class="v8-card" style="padding:14px 16px;"><div style="font-size:12px;color:#6b7280;">⚠️ 低库存预警合计</div><div style="font-size:24px;font-weight:800;margin:4px 0;color:' + ((s.low_cnt || 0) > 0 ? '#dc2626' : '#111') + ';">' + (s.low_cnt || 0) + ' <span style="font-size:12px;font-weight:400;color:#6b7280;">项待补货</span></div><div style="font-size:12px;color:#6b7280;">总库存 ' + (s.total_stock || 0) + ' 件</div></div>' +
            '<div class="v8-card" style="padding:14px 16px;"><div style="font-size:12px;color:#6b7280;">💰 在库参考货值</div><div style="font-size:24px;font-weight:800;margin:4px 0;">¥' + Number(s.total_value || 0).toFixed(2) + '</div><div style="font-size:12px;color:#6b7280;">共 ' + (s.all_cnt || 0) + ' 种耗材</div></div>';
        }
        var tb = document.getElementById('conTb');
        if (!tb) return;
        tb.innerHTML = conCache.length ? conCache.map(function(x){
          var isLow = (x.stock || 0) <= (x.min_stock || 0);
          var stTag = isLow
            ? '<span style="background:#fee2e2;color:#b91c1c;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:700;">⚠️ 库存不足</span>'
            : '<span style="background:#f3f4f6;color:#111;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:600;">正常</span>';
          var domTag = x.domain === 'IT耗材' ? '<span class="v8-pill dk">IT耗材</span>' : '<span class="v8-pill">行政耗材</span>';
          return '<tr><td>' + domTag + '</td><td><strong>' + esc(x.name) + '</strong></td><td>' + esc(x.category || '-') + '</td><td style="font-size:12px;color:#4b5563;">' + esc(x.spec || '-') + '</td>' +
            '<td><strong style="font-size:14px;color:' + (isLow ? '#dc2626' : '#111') + ';">' + (x.stock || 0) + '</strong> ' + esc(x.unit || '') + '</td>' +
            '<td style="color:#6b7280;">' + (x.min_stock || 0) + ' ' + esc(x.unit || '') + '</td>' +
            '<td>' + (x.price ? ('¥' + Number(x.price).toFixed(2)) : '-') + '</td>' +
            '<td style="font-size:12.5px;">' + esc(x.location || '-') + '</td><td>' + stTag + '</td>' +
            '<td style="white-space:nowrap;">' +
              '<button type="button" class="v8-btn sm" data-cact="in" data-cid="' + x.id + '">+入库</button> ' +
              '<button type="button" class="v8-btn sm pri" data-cact="out" data-cid="' + x.id + '">-领用</button> ' +
              '<button type="button" class="v8-btn sm" data-cact="edit" data-cid="' + x.id + '">编辑</button> ' +
              '<button type="button" class="v8-btn sm dan" data-cact="del" data-cid="' + x.id + '">删</button>' +
            '</td></tr>';
        }).join('') : '<tr><td colspan="10" class="v8-empty">当前分类下暂无耗材记录，点击右上角「+ 新增耗材」开始录入</td></tr>';
      });
  }

  function loadConLogs(){
    var kw = (document.getElementById('conKw') && document.getElementById('conKw').value) || '';
    fetch('/api/consumables/logs?domain=' + encodeURIComponent(curDom) + '&kw=' + encodeURIComponent(kw) + '&t=' + Date.now())
      .then(function(r){ return r.json(); }).then(function(d){
        var tb = document.getElementById('conLogTb');
        if (!tb || !d || !d.ok) return;
        var arr = d.items || [];
        tb.innerHTML = arr.length ? arr.map(function(l){
          var isAdd = (l.delta || 0) > 0;
          return '<tr><td style="font-size:12px;color:#4b5563;white-space:nowrap;">' + esc(l.created_at) + '</td>' +
            '<td><span class="v8-pill ' + (l.domain === 'IT耗材' ? 'dk' : '') + '">' + esc(l.domain) + '</span></td>' +
            '<td><strong>' + esc(l.item_name) + '</strong></td>' +
            '<td>' + esc(l.op_type) + '</td>' +
            '<td style="font-weight:700;color:' + (isAdd ? '#166534' : '#b91c1c') + ';">' + (isAdd ? ('+' + l.delta) : l.delta) + '</td>' +
            '<td style="font-size:12.5px;">' + l.before_stock + ' → <strong>' + l.after_stock + '</strong></td>' +
            '<td>' + esc(l.person || '-') + '</td><td>' + esc(l.department || '-') + '</td>' +
            '<td style="font-size:12px;color:#4b5563;">' + esc(l.notes || '-') + '</td></tr>';
        }).join('') : '<tr><td colspan="9" class="v8-empty">暂无出入库流水记录</td></tr>';
      });
  }

  function reloadCurrent(){ if (curSub === 'stock') loadConsumables(); else loadConLogs(); }

  document.getElementById('conDomTabs').addEventListener('click', function(e){
    var b = e.target.closest('[data-dom]');
    if (!b) return;
    document.querySelectorAll('#conDomTabs .v8-tab').forEach(function(x){ x.classList.remove('act'); });
    b.classList.add('act');
    curDom = b.getAttribute('data-dom');
    reloadCurrent();
  });
  document.getElementById('conSubTabs').addEventListener('click', function(e){
    var b = e.target.closest('[data-sub]');
    if (!b) return;
    document.querySelectorAll('#conSubTabs .v8-tab').forEach(function(x){ x.classList.remove('act'); });
    b.classList.add('act');
    curSub = b.getAttribute('data-sub');
    document.getElementById('conStockPane').style.display = curSub === 'stock' ? '' : 'none';
    document.getElementById('conLogPane').style.display = curSub === 'logs' ? '' : 'none';
    document.getElementById('conLowWrap').style.display = curSub === 'stock' ? 'inline-flex' : 'none';
    reloadCurrent();
  });

  document.getElementById('conSearchBtn').addEventListener('click', reloadCurrent);
  document.getElementById('conLowChk').addEventListener('change', loadConsumables);

  var conModal = document.getElementById('conModal');
  var adjModal = document.getElementById('conAdjModal');
  document.getElementById('cf-dom').addEventListener('change', function(){ fillCatDatalist(this.value); });

  function openConEdit(item){
    var dom = item ? item.domain : (curDom || 'IT耗材');
    document.getElementById('conDlgTitle').textContent = item ? '编辑耗材' : ('新增 ' + dom);
    document.getElementById('cf-id').value = item ? item.id : '';
    document.getElementById('cf-dom').value = dom;
    fillCatDatalist(dom);
    document.getElementById('cf-cat').value = item ? (item.category || '') : '';
    document.getElementById('cf-name').value = item ? (item.name || '') : '';
    document.getElementById('cf-spec').value = item ? (item.spec || '') : '';
    document.getElementById('cf-stock').value = item ? (item.stock || 0) : 0;
    document.getElementById('cf-min').value = item ? (item.min_stock || 0) : 5;
    document.getElementById('cf-unit').value = item ? (item.unit || '个') : '个';
    document.getElementById('cf-price').value = item ? (item.price || 0) : 0;
    document.getElementById('cf-loc').value = item ? (item.location || '') : '';
    document.getElementById('cf-sup').value = item ? (item.supplier || '') : '';
    document.getElementById('cf-notes').value = item ? (item.notes || '') : '';
    conModal.style.display = 'flex';
  }

  document.getElementById('conAddBtn').addEventListener('click', function(){ openConEdit(null); });
  document.getElementById('conCancelBtn').addEventListener('click', function(){ conModal.style.display = 'none'; });
  document.getElementById('conSaveBtn').addEventListener('click', function(){
    var payload = {
      id: document.getElementById('cf-id').value ? parseInt(document.getElementById('cf-id').value, 10) : null,
      domain: document.getElementById('cf-dom').value,
      category: document.getElementById('cf-cat').value,
      name: document.getElementById('cf-name').value,
      spec: document.getElementById('cf-spec').value,
      stock: parseInt(document.getElementById('cf-stock').value, 10) || 0,
      min_stock: parseInt(document.getElementById('cf-min').value, 10) || 0,
      unit: document.getElementById('cf-unit').value,
      price: parseFloat(document.getElementById('cf-price').value) || 0,
      location: document.getElementById('cf-loc').value,
      supplier: document.getElementById('cf-sup').value,
      notes: document.getElementById('cf-notes').value
    };
    fetch('/api/consumables/save', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) })
      .then(function(r){ return r.json(); }).then(function(d){
        if (d && d.ok) { conModal.style.display = 'none'; loadConsumables(); }
        else alert((d && d.error) || '保存失败');
      });
  });

  document.getElementById('conTb').addEventListener('click', function(e){
    var btn = e.target.closest('[data-cact]');
    if (!btn) return;
    var act = btn.getAttribute('data-cact'), id = parseInt(btn.getAttribute('data-cid'), 10);
    var item = conCache.find(function(x){ return x.id === id; });
    if (!item) return;
    if (act === 'edit') { openConEdit(item); return; }
    if (act === 'del') {
      if (!confirm('确定删除耗材「' + item.name + '」吗？')) return;
      fetch('/api/consumables/delete', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id:id}) }).then(loadConsumables);
      return;
    }
    var op = act === 'in' ? '入库' : '领用出库';
    document.getElementById('caTitle').textContent = (act === 'in' ? '📥 耗材采购入库' : '📤 耗材领用出库');
    document.getElementById('ca-id').value = id;
    document.getElementById('ca-op').value = op;
    document.getElementById('caInfo').innerHTML = '<strong>' + esc(item.name) + '</strong>（' + esc(item.domain) + '） · 当前库存：<strong>' + item.stock + ' ' + esc(item.unit) + '</strong>';
    document.getElementById('ca-qty').value = 1;
    document.getElementById('ca-person').value = '';
    document.getElementById('ca-dept').value = '';
    document.getElementById('ca-notes').value = '';
    adjModal.style.display = 'flex';
  });

  document.getElementById('caCancelBtn').addEventListener('click', function(){ adjModal.style.display = 'none'; });
  document.getElementById('caSaveBtn').addEventListener('click', function(){
    var payload = {
      id: parseInt(document.getElementById('ca-id').value, 10),
      op_type: document.getElementById('ca-op').value,
      qty: parseInt(document.getElementById('ca-qty').value, 10) || 0,
      person: document.getElementById('ca-person').value,
      department: document.getElementById('ca-dept').value,
      notes: document.getElementById('ca-notes').value
    };
    fetch('/api/consumables/adjust', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) })
      .then(function(r){ return r.json(); }).then(function(d){
        if (d && d.ok) { adjModal.style.display = 'none'; loadConsumables(); }
        else alert((d && d.error) || '提交失败');
      });
  });

  document.getElementById('conExpBtn').addEventListener('click', function(){
    fetch('/api/consumables/export').then(function(r){ return r.blob(); }).then(function(b){
      var fn = 'ITAdmin_耗材库存台账_' + new Date().toISOString().slice(0,10) + '.xlsx';
      var u = URL.createObjectURL(b), a = document.createElement('a');
      a.href = u; a.download = fn; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function(){ URL.revokeObjectURL(u); }, 5000);
    });
  });

  var conNavBtn = document.querySelector('button[data-v="consumables"]');
  if (conNavBtn) conNavBtn.addEventListener('click', function(){ setTimeout(reloadCurrent, 30); });
})();
</script>
<!--ITAdmin_V10_CON_JS_END-->

<!--ITAdmin_V101_FX_START-->
<style id="v101-home-fx-css">
#guide-portal {
  background-color: #f4f6f9 !important;
  background-image:
    radial-gradient(circle at 12% 30%, rgba(17,24,39,0.045) 0%, transparent 42%),
    radial-gradient(circle at 88% 72%, rgba(59,130,246,0.045) 0%, transparent 45%),
    radial-gradient(rgba(17,24,39,0.07) 1px, transparent 1px) !important;
  background-size: 100% 100%, 100% 100%, 24px 24px !important;
}
.gp-hero {
  position: relative !important;
  overflow: hidden !important;
  background: radial-gradient(ellipse at 20% 20%, #1d2230 0%, #0d0e12 55%, #070709 100%) !important;
}
.gp-hero::before, .gp-hero::after {
  content: "";
  position: absolute;
  border-radius: 50%;
  filter: blur(65px);
  pointer-events: none;
  z-index: 0;
}
.gp-hero::before {
  width: 420px; height: 420px;
  top: -180px; left: -80px;
  background: rgba(255, 255, 255, 0.09);
  animation: gpOrbA 14s ease-in-out infinite alternate;
}
.gp-hero::after {
  width: 360px; height: 360px;
  bottom: -170px; right: 6%;
  background: rgba(148, 163, 184, 0.12);
  animation: gpOrbB 17s ease-in-out infinite alternate;
}
@keyframes gpOrbA {
  0% { transform: translate(0, 0) scale(1); }
  100% { transform: translate(110px, 55px) scale(1.18); }
}
@keyframes gpOrbB {
  0% { transform: translate(0, 0) scale(1); }
  100% { transform: translate(-100px, -45px) scale(1.22); }
}
#gpHeroCanvas {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
  z-index: 1;
}
.gp-hero-in {
  position: relative;
  z-index: 2;
}
.gp-addr-bar {
  backdrop-filter: blur(8px);
  transition: background 0.2s, border-color 0.2s;
}
.gp-addr-bar:hover {
  background: rgba(255,255,255,0.13);
  border-color: rgba(255,255,255,0.28);
}
#gp-open-admin-btn {
  transition: transform 0.18s ease, box-shadow 0.18s ease !important;
  box-shadow: 0 4px 16px rgba(0,0,0,0.25);
}
#gp-open-admin-btn:hover {
  transform: translateY(-2px);
  box-shadow: 0 8px 24px rgba(255,255,255,0.22);
}
.gp-nav-wrap {
  background: rgba(255,255,255,0.84) !important;
  backdrop-filter: blur(14px) !important;
}
.gp-card {
  background: rgba(255,255,255,0.92) !important;
  backdrop-filter: blur(8px);
  transition: transform 0.22s ease, box-shadow 0.22s ease, border-color 0.22s ease, opacity 0.45s ease !important;
}
.gp-card:hover {
  transform: translateY(-2px);
  border-color: #d1d5db !important;
  box-shadow: 0 10px 28px rgba(15, 23, 42, 0.06) !important;
}
.gp-card.gp-reveal {
  opacity: 0;
  transform: translateY(16px);
}
.gp-card.gp-reveal.gp-in {
  opacity: 1;
  transform: translateY(0);
}
.gp-fig img {
  transition: transform 0.35s ease;
}
.gp-fig:hover img {
  transform: scale(1.03);
}
</style>

<script id="v101-home-fx-js">
(function(){
  var portal = document.getElementById('guide-portal');
  var hero = portal ? portal.querySelector('.gp-hero') : null;
  if (!portal || !hero) return;

  // 1. 顶部深黑区域：算力粒子星网 Canvas 动效（支持鼠标交互）
  var cv = document.createElement('canvas');
  cv.id = 'gpHeroCanvas';
  hero.insertBefore(cv, hero.firstChild);
  var ctx = cv.getContext('2d');
  var W = 0, H = 0, pts = [], mouse = { x: -999, y: -999 };

  function resize(){
    var rect = hero.getBoundingClientRect();
    W = Math.max(300, Math.round(rect.width));
    H = Math.max(180, Math.round(rect.height));
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    cv.width = W * dpr;
    cv.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var count = W < 640 ? 28 : 54;
    if (pts.length !== count) {
      pts = [];
      for (var i = 0; i < count; i++) {
        pts.push({
          x: Math.random() * W,
          y: Math.random() * H,
          vx: (Math.random() - 0.5) * 0.42,
          vy: (Math.random() - 0.5) * 0.36,
          r: 1.1 + Math.random() * 1.4
        });
      }
    }
  }

  hero.addEventListener('mousemove', function(e){
    var rect = hero.getBoundingClientRect();
    mouse.x = e.clientX - rect.left;
    mouse.y = e.clientY - rect.top;
  });
  hero.addEventListener('mouseleave', function(){ mouse.x = -999; mouse.y = -999; });
  window.addEventListener('resize', resize);
  resize();

  function tick(){
    requestAnimationFrame(tick);
    if (portal.style.display === 'none') return;
    if (W <= 0 || H <= 0) resize();
    ctx.clearRect(0, 0, W, H);
    for (var i = 0; i < pts.length; i++) {
      var p = pts[i];
      p.x += p.vx;
      p.y += p.vy;
      if (p.x < 0 || p.x > W) p.vx *= -1;
      if (p.y < 0 || p.y > H) p.vy *= -1;

      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(255,255,255,0.42)';
      ctx.fill();

      for (var j = i + 1; j < pts.length; j++) {
        var q = pts[j];
        var dx = p.x - q.x, dy = p.y - q.y;
        var dist = dx * dx + dy * dy;
        if (dist < 15500) {
          var a = (1 - Math.sqrt(dist) / 125) * 0.22;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.strokeStyle = 'rgba(255,255,255,' + a.toFixed(3) + ')';
          ctx.lineWidth = 0.8;
          ctx.stroke();
        }
      }
      if (mouse.x > 0) {
        var mx = p.x - mouse.x, my = p.y - mouse.y;
        var md = mx * mx + my * my;
        if (md < 24000) {
          var ma = (1 - Math.sqrt(md) / 155) * 0.38;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(mouse.x, mouse.y);
          ctx.strokeStyle = 'rgba(255,255,255,' + ma.toFixed(3) + ')';
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      }
    }
  }
  tick();

  // 2. 卡片滚动柔和入场动效
  var box = document.getElementById('gp-sections-box');
  if (box && 'IntersectionObserver' in window) {
    var io = new IntersectionObserver(function(entries){
      entries.forEach(function(en){
        if (en.isIntersecting) { en.target.classList.add('gp-in'); io.unobserve(en.target); }
      });
    }, { root: portal, threshold: 0.06 });

    function bindCards(){
      box.querySelectorAll('.gp-card').forEach(function(c, idx){
        if (c.dataset.fxBound) return;
        c.dataset.fxBound = '1';
        if (idx >= 2) { c.classList.add('gp-reveal'); io.observe(c); }
      });
    }
    new MutationObserver(bindCards).observe(box, { childList: true });
    bindCards();
  }
})();
</script>
<!--ITAdmin_V101_FX_END-->

<!--ITAdmin_V102_SIDEFX_START-->
<style id="v102-side-fx-css">
aside.side {
  background: radial-gradient(ellipse at 18% 12%, #1d2230 0%, #0d0e12 52%, #070709 100%) !important;
  overflow-x: hidden !important;
}
aside.side::before, aside.side::after {
  content: "";
  position: absolute;
  border-radius: 50%;
  filter: blur(55px);
  pointer-events: none;
  z-index: 0;
}
aside.side::before {
  width: 220px; height: 220px;
  top: -70px; left: -60px;
  background: rgba(255,255,255,0.08);
  animation: sideOrbA 15s ease-in-out infinite alternate;
}
aside.side::after {
  width: 200px; height: 200px;
  bottom: 40px; right: -70px;
  background: rgba(148,163,184,0.11);
  animation: sideOrbB 18s ease-in-out infinite alternate;
}
@keyframes sideOrbA {
  0% { transform: translate(0, 0) scale(1); }
  100% { transform: translate(45px, 90px) scale(1.18); }
}
@keyframes sideOrbB {
  0% { transform: translate(0, 0) scale(1); }
  100% { transform: translate(-40px, -85px) scale(1.2); }
}
#sideFxCanvas {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
  z-index: 0;
}
aside.side > *:not(#sideFxCanvas) {
  position: relative;
  z-index: 1;
}
</style>

<script id="v102-side-fx-js">
(function(){
  var side = document.querySelector('aside.side');
  var appShell = document.getElementById('appShell');
  if (!side) return;

  // 1. 默认收起「资产管理」和「IT网络运维」子菜单，并同步小三角箭头为收起状态
  function collapseDefaultMenus(){
    ['assetSubNav', 'netSubNav'].forEach(function(id){
      var sub = document.getElementById(id);
      if (!sub) return;
      sub.style.display = 'none';
      var prev = sub.previousElementSibling;
      if (prev) {
        var arrows = prev.querySelectorAll('span, i, b');
        arrows.forEach(function(a){
          var t = (a.textContent || '').trim();
          if (t === '▾' || t === '▼') a.textContent = '▸';
        });
      }
    });
  }
  collapseDefaultMenus(); if (appShell) { new MutationObserver(function(){ if (appShell.classList.contains("show") && !side.dataset.initCollapsed) { side.dataset.initCollapsed = "1"; setTimeout(collapseDefaultMenus, 80); setTimeout(collapseDefaultMenus, 400); } }).observe(appShell, { attributes: true, attributeFilter: ["class"] }); } setTimeout(collapseDefaultMenus, 350); setTimeout(collapseDefaultMenus, 900);

  // 2. 左侧导航栏同款算力粒子星网 Canvas 动效
  var cv = document.createElement('canvas');
  cv.id = 'sideFxCanvas';
  side.insertBefore(cv, side.firstChild);
  var ctx = cv.getContext('2d');
  var W = 0, H = 0, pts = [], mouse = { x: -999, y: -999 };

  function resize(){
    var rect = side.getBoundingClientRect();
    W = Math.max(200, Math.round(rect.width));
    H = Math.max(500, Math.round(Math.max(rect.height, side.scrollHeight)));
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    cv.width = W * dpr;
    cv.height = H * dpr;
    cv.style.height = H + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var count = 26;
    if (pts.length !== count) {
      pts = [];
      for (var i = 0; i < count; i++) {
        pts.push({
          x: Math.random() * W,
          y: Math.random() * H,
          vx: (Math.random() - 0.5) * 0.34,
          vy: (Math.random() - 0.5) * 0.34,
          r: 1.0 + Math.random() * 1.3
        });
      }
    }
  }

  side.addEventListener('mousemove', function(e){
    var rect = side.getBoundingClientRect();
    mouse.x = e.clientX - rect.left;
    mouse.y = e.clientY - rect.top + side.scrollTop;
  });
  side.addEventListener('mouseleave', function(){ mouse.x = -999; mouse.y = -999; });
  window.addEventListener('resize', resize);
  side.addEventListener('click', function(){ setTimeout(resize, 120); });
  resize();

  function tick(){
    requestAnimationFrame(tick);
    if (appShell && !appShell.classList.contains('show')) return;
    if (W <= 0 || H <= 0) resize();
    ctx.clearRect(0, 0, W, H);
    for (var i = 0; i < pts.length; i++) {
      var p = pts[i];
      p.x += p.vx;
      p.y += p.vy;
      if (p.x < 0 || p.x > W) p.vx *= -1;
      if (p.y < 0 || p.y > H) p.vy *= -1;

      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(255,255,255,0.4)';
      ctx.fill();

      for (var j = i + 1; j < pts.length; j++) {
        var q = pts[j];
        var dx = p.x - q.x, dy = p.y - q.y;
        var dist = dx * dx + dy * dy;
        if (dist < 11000) {
          var a = (1 - Math.sqrt(dist) / 105) * 0.22;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.strokeStyle = 'rgba(255,255,255,' + a.toFixed(3) + ')';
          ctx.lineWidth = 0.8;
          ctx.stroke();
        }
      }
      if (mouse.x > 0) {
        var mx = p.x - mouse.x, my = p.y - mouse.y;
        var md = mx * mx + my * my;
        if (md < 16000) {
          var ma = (1 - Math.sqrt(md) / 126) * 0.36;
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(mouse.x, mouse.y);
          ctx.strokeStyle = 'rgba(255,255,255,' + ma.toFixed(3) + ')';
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      }
    }
  }
  tick();
})();
</script>
<!--ITAdmin_V102_SIDEFX_END-->





<!--ITAdmin_V103_ICONS_START-->
<style id="v103-icons-css">
aside.side .nav-svg {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  stroke: currentColor;
  fill: none;
  stroke-width: 1.85;
  stroke-linecap: round;
  stroke-linejoin: round;
  vertical-align: -3px;
  margin-right: 9px;
  opacity: 0.92;
}
</style>

<script id="v103-icons-js">
(function(){
  var side = document.querySelector('aside.side');
  if (!side) return;

  var ICONS = {
    '总览仪表盘': '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/>',
    '资产管理': '<path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/>',
    'IT 资产管理': '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/>',
    '行政资产管理': '<rect x="4" y="2" width="16" height="20" rx="2"/><path d="M9 22v-4h6v4"/><path d="M8 6h.01M16 6h.01M8 10h.01M16 10h.01M8 14h.01M16 14h.01"/>',
    '折旧计算报表': '<path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/>',
    '资产盘点管理': '<rect x="3" y="5" width="6" height="6" rx="1"/><path d="m3 17 2 2 4-4"/><path d="M13 6h8M13 12h8M13 18h8"/>',
    '流转变更记录': '<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/>',
    '耗材库存管理': '<path d="M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4Z"/><path d="M3 6h18"/><path d="M16 10a4 4 0 0 1-8 0"/>',
    '特殊/自备名单': '<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><path d="M9 12h6M9 16h6"/>',
    '入离职交接单': '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/><path d="M9 15l2 2 4-4"/>',
    '备份与操作日志': '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/>',
    'IT网络运维': '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10Z"/>',
    '可视化巡检大屏': '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/><path d="M6 12l3-3 3 2 5-5"/>',
    '一键巡检与测速': '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    '防火墙与外网': '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>',
    'AP与无线管理': '<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/>',
    '核心与接入交换机': '<rect x="2" y="4" width="20" height="6" rx="1.5"/><rect x="2" y="14" width="20" height="6" rx="1.5"/><path d="M6 7h.01M6 17h.01M10 7h.01M10 17h.01"/>',
    'VLAN与子网规划': '<rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="17" width="6" height="5" rx="1"/><rect x="16" y="17" width="6" height="5" rx="1"/><path d="M12 7v5M5 17v-3a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v3"/>',
    '维保与续费预警': '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2"/><path d="M5 3 2 6M22 6l-3-3"/>',
    '门禁管理': '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>',
    'IT行政指南': '<path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2Z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7Z"/>',
    '账号与系统设置': '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/>'
  };

  function makeSvg(pathHtml){
    return '<svg class="nav-svg" viewBox="0 0 24 24">' + pathHtml + '</svg>';
  }

  function replaceEl(el){
    if (!el || el.querySelector('.nav-svg') || el.closest('.sfoot')) return;
    var rawTxt = (el.innerText || '').trim();
    var matchedKey = null;
    var keys = Object.keys(ICONS).sort(function(a,b){ return b.length - a.length; });
    for (var ki = 0; ki < keys.length; ki++) {
      if (rawTxt.indexOf(keys[ki]) !== -1) { matchedKey = keys[ki]; break; }
    }
    if (!matchedKey) return;

    var arrow = null;
    var spans = el.querySelectorAll('span');
    for (var s = 0; s < spans.length; s++) {
      var st = (spans[s].textContent || '').trim();
      if (st === '▸' || st === '▾' || st === '▼' || st === '▶') { arrow = spans[s].cloneNode(true); break; }
    }
    el.innerHTML = '<span style="display:inline-flex;align-items:center;">' + makeSvg(ICONS[matchedKey]) + '<span>' + matchedKey + '</span></span>';
    if (arrow) el.appendChild(arrow);
  }

  function applyFlatIcons(){
    ['assetSubNav', 'netSubNav'].forEach(function(id){
      var sub = document.getElementById(id);
      if (sub && sub.previousElementSibling) replaceEl(sub.previousElementSibling);
    });
    side.querySelectorAll('button').forEach(replaceEl);
  }
  applyFlatIcons();
  setTimeout(applyFlatIcons, 300);
})();
</script>
<!--ITAdmin_V103_ICONS_END-->

<!--ITAdmin_V106_SNAP_JS_START-->
<script id="v106-snap-js">
(function(){
  var URL_MAP = [
    { match: '/api/net/health-check', key: 'health' },
    { match: '/api/net/speedtest',    key: 'speed' },
    { match: '/api/net/ap-scan',      key: 'ap_scan' },
    { match: '/api/net/door-status',  key: 'door' },
    { match: '/api/net/deep-inspect', key: 'deep' },
    { match: '/api/net/nas-status',   key: 'nas' }
  ];

  var replayMode = false;
  var snapData = {};
  var hasReplayed = false;

  function matchKey(url){
    for (var i = 0; i < URL_MAP.length; i++) {
      if (url.indexOf(URL_MAP[i].match) !== -1) return URL_MAP[i].key;
    }
    return null;
  }

  var prevFetch = window.fetch;
  window.fetch = function(){
    var url = typeof arguments[0] === 'string' ? arguments[0] : (arguments[0] && arguments[0].url) || '';
    var k = matchKey(url);
    if (replayMode && k) {
      if (snapData[k]) {
        return Promise.resolve(new Response(JSON.stringify(snapData[k]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        }));
      }
      return Promise.reject(new Error('no_snapshot'));
    }
    var p = prevFetch.apply(this, arguments);
    if (k && !replayMode) {
      p.then(function(res){
        if (res && res.ok) {
          res.clone().json().then(function(d){
            if (d && !d.error) {
              snapData[k] = d;
              prevFetch('/api/net/save-snapshot', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ key: k, data: d })
              }).catch(function(){});
            }
          }).catch(function(){});
        }
      }).catch(function(){});
    }
    return p;
  };

  function replayLastSnapshot(){
    if (hasReplayed) return;
    prevFetch('/api/net/last-snapshot?t=' + Date.now()).then(function(r){ return r.json(); }).then(function(d){
      if (!d || !d.ok || !d.snapshot) return;
      snapData = d.snapshot;
      if (!Object.keys(snapData).length) return;
      hasReplayed = true;

      replayMode = true;
      try {
        // 触发主「一键全网巡检 + 测速」按钮和门禁「一键检测」按钮，直接用快照秒速还原全页
        var sec = document.getElementById('v-net_check');
        if (sec) {
          var btns = sec.querySelectorAll('button');
          for (var i = 0; i < btns.length; i++) {
            var t = (btns[i].innerText || '').trim();
            if (t.indexOf('一键全网巡检') !== -1 && (snapData.health || snapData.speed || snapData.ap_scan)) {
              btns[i].click();
              break;
            }
          }
          var doorBtn = document.getElementById('btnOnlyDoor');
          if (doorBtn && snapData.door) {
            setTimeout(function(){ doorBtn.click(); }, 40);
          }
        }
      } catch(e) {}
      setTimeout(function(){ replayMode = false; }, 600);
    }).catch(function(){});
  }

  // 进入后台且打开一键巡检页时自动还原（避免重复探测）
  var netNavBtn = document.querySelector('button[data-v="net_check"]');
  if (netNavBtn) netNavBtn.addEventListener('click', function(){ setTimeout(replayLastSnapshot, 120); });
  var appShell = document.getElementById('appShell');
  if (appShell) {
    new MutationObserver(function(){
      if (appShell.classList.contains('show')) setTimeout(replayLastSnapshot, 500);
    }).observe(appShell, { attributes: true, attributeFilter: ['class'] });
  }
  setTimeout(function(){
    if (appShell && appShell.classList.contains('show')) replayLastSnapshot();
  }, 700);
})();
</script>
<!--ITAdmin_V106_SNAP_JS_END-->

<!--ITAdmin_V105_SEC_JS_START-->
<script id="v105-sec-js">
(function(){
  var memCache = {};
  function fetchSecret(tok){
    if (memCache[tok]) return Promise.resolve(memCache[tok]);
    return fetch('/api/net/reveal-secret', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: tok })
    }).then(function(r){ return r.json(); }).then(function(d){
      if (d && d.ok) { memCache[tok] = d.value; return d.value; }
      throw new Error((d && d.error) || '二次验证已过期，请重新输入管理员密码');
    });
  }

  function wrapToggle(origFn){
    return function(btn){
      var tr = btn && btn.closest ? btn.closest('tr') : null;
      var td = tr ? tr.querySelector('[data-v]') : null;
      if (td && td.dataset.v && td.dataset.v.indexOf('__SEC_') === 0) {
        if (td.textContent.indexOf('••') === -1) {
          td.textContent = '••••••••';
          btn.textContent = btn.textContent.length === 1 ? '显' : '显示';
          return;
        }
        var authFn = window.requireSecAuth;
        var goReveal = function(){
          fetchSecret(td.dataset.v).then(function(realVal){
            td.textContent = realVal;
            btn.textContent = btn.textContent.length === 1 ? '隐' : '隐藏';
          }).catch(function(e){ alert(e.message); });
        };
        if (authFn) authFn(goReveal); else goReveal();
        return;
      }
      if (origFn) return origFn.apply(this, arguments);
    };
  }

  function wrapCopy(origFn){
    return function(val){
      if (typeof val === 'string' && val.indexOf('__SEC_') === 0) {
        var authFn = window.requireSecAuth;
        var goCopy = function(){
          fetchSecret(val).then(function(realVal){
            if (navigator.clipboard && window.isSecureContext) {
              navigator.clipboard.writeText(realVal).then(function(){ if (window.toast) window.toast('已复制到剪贴板'); }).catch(function(){ if (origFn) origFn(realVal); });
            } else if (origFn) {
              origFn(realVal);
            }
          }).catch(function(e){ alert(e.message); });
        };
        if (authFn) authFn(goCopy); else goCopy();
        return;
      }
      if (origFn) return origFn.apply(this, arguments);
    };
  }

  window.togSec = wrapToggle(window.togSec);
  window.toggleSec = wrapToggle(window.toggleSec);
  window.copyTxt = wrapCopy(window.copyTxt);
  window.copyText = wrapCopy(window.copyText);

  document.addEventListener('click', function(e){
    var btn = e.target.closest('button');
    if (!btn || (btn.innerText || '').indexOf('展开') === -1) return;
    var card = btn.closest('.card');
    if (!card || (card.innerText || '').indexOf('原始网络配置文档') === -1) return;
    var pre = card.querySelector('pre');
    if (!pre || pre.dataset.loadedReal) return;
    setTimeout(function(){
      if (window.getComputedStyle(pre).display !== 'none') {
        fetchSecret('__RAW_NET_DOC__').then(function(txt){
          pre.textContent = txt;
          pre.dataset.loadedReal = '1';
        }).catch(function(){});
      }
    }, 350);
  });
})();
</script>
<!--ITAdmin_V105_SEC_JS_END-->
<!--ITAdmin_MAXKB_EMBED_START-->
<style id="maxkb-embed-zfix">
.maxkb-chat-button,#maxkb-chat-container,[id*="maxkb"],[class*="maxkb"]{z-index:9950 !important;}
</style>
<script id="itadmin-maxkb-switcher">
(function(){
  var GUIDE_SRC = ''; // 如需开启首页 MaxKB 浮窗，请通过环境变量或此处填入您的浮窗 embed 地址
  var curMode = '', switching = false;
  function clearWidget(){
    document.querySelectorAll('[id^="maxkb"], .maxkb-chat-button, #maxkb-chat-container, script[data-itadmin-mkb]').forEach(function(el){
      try { el.remove(); } catch(e){}
    });
  }
  function mountScript(src){
    clearWidget();
    var s = document.createElement('script');
    s.async = true;
    s.defer = true;
    s.setAttribute('data-itadmin-mkb', '1');
    var origAdd = window.addEventListener;
    var hooked = false;
    if (document.readyState === 'complete') {
      hooked = true;
      window.addEventListener = function(type, fn, opts){
        if (type === 'load' && typeof fn === 'function' && String(fn).indexOf('initMaxkb') >= 0) {
          setTimeout(fn, 0);
          return;
        }
        return origAdd.call(window, type, fn, opts);
      };
    }
    var restore = function(){
      if (hooked) { window.addEventListener = origAdd; hooked = false; }
    };
    s.onload = function(){ setTimeout(restore, 50); };
    s.onerror = restore;
    s.src = src + (src.indexOf('?') >= 0 ? '&' : '?') + '_v=' + Date.now();
    document.body.appendChild(s);
  }
  function syncWidget(){
    if (switching) return;
    var appShell = document.getElementById('appShell');
    var isAdmin = !!(appShell && appShell.classList.contains('show'));
    var want = isAdmin ? 'admin' : 'guide';
    if (want === curMode) return;
    if (want === 'admin') {
      switching = true;
      fetch('/api/maxkb/embed-config?t=' + Date.now())
        .then(function(r){ return r.ok ? r.json() : null; })
        .then(function(d){
          switching = false;
          if (d && d.ok && d.src) {
            curMode = 'admin';
            mountScript(d.src);
          } else {
            curMode = 'guide';
            mountScript(GUIDE_SRC);
          }
        })
        .catch(function(){
          switching = false;
          curMode = 'guide';
          mountScript(GUIDE_SRC);
        });
    } else {
      curMode = 'guide';
      if (GUIDE_SRC) mountScript(GUIDE_SRC); else clearWidget();
    }
  }
  var appShell = document.getElementById('appShell');
  if (appShell) {
    new MutationObserver(syncWidget).observe(appShell, { attributes: true, attributeFilter: ['class'] });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', syncWidget);
  else syncWidget();
  setTimeout(syncWidget, 400);
})();
</script>
<!--ITAdmin_MAXKB_EMBED_END-->
</body></html>"""



# === ITAdmin_GUIDE_API_START ===
import os as _gos, re as _gre, json as _gjson, sqlite3 as _gsql, time as _gtime, base64 as _gb64, uuid as _guuid
from fastapi import Request as _GReq
from fastapi.responses import JSONResponse as _GJsonResp, Response as _GResp

def _g_db_path():
    p = globals().get('DB_PATH')
    if p:
        return str(p)
    if _gos.path.exists('/app/data/assets.db'):
        return '/app/data/assets.db'
    return _gos.path.join(_gos.path.dirname(_gos.path.abspath(__file__)), 'data', 'assets.db')

def _g_img_dir():
    d = _gos.path.join(_gos.path.dirname(_gos.path.abspath(_g_db_path())), 'guide_images')
    _gos.makedirs(d, exist_ok=True)
    return d

_G_DEFAULT_SECTIONS = [
    {
        'sort_order': 10, 'anchor': 'addr', 'nav_label': '地址与交通', 'title': '办公地址与交通指引', 'subtitle': '导航与停车指引',
        'content_html': '<p><strong>办公地址：</strong>示例市示例区科技园 10 号楼（请在后台替换为贵司实际地址）</p><p><strong>地图导航：</strong>高德 &amp; 百度地图搜索「示例科技有限公司」</p><p><strong>自驾停车：</strong>进入地库后按指引停放车辆，从主楼电梯厅刷卡或人脸识别进入办公区。</p>',
        'copy_items': [
            {'desc': '办公地址', 'label': '复制地址', 'text': '示例市示例区科技园 10 号楼'},
            {'desc': '高德 / 百度导航搜索', 'label': '复制导航名', 'text': '示例科技有限公司'}
        ],
        'images': []
    },
    {
        'sort_order': 20, 'anchor': 'route', 'nav_label': '进出与外卖', 'title': '楼宇进出动线及外卖快递', 'subtitle': '日常通行规范',
        'content_html': '<p>楼宇入口分设员工通道与外卖快递放置区（示例模板，可在后台按实际修改）：</p><p>• <strong>员工通道：</strong>日常上下班请统一由此门通行。</p><p>• <strong>外卖快递放置区：</strong>点餐及收件时请提醒配送员放至指定快递架，取件请走员工通道。</p>',
        'copy_items': [], 'images': []
    },
    {
        'sort_order': 30, 'anchor': 'floor', 'nav_label': '楼层分布', 'title': '楼层分布（示例）', 'subtitle': '1F – 5F 办公区域',
        'content_html': '<table class="gp-table"><thead><tr><th style="width:90px;">楼层</th><th>办公区域（可在后台自定义）</th></tr></thead><tbody><tr><td><span class="gp-tag">一层</span></td><td>前台接待区、综合办公区 A</td></tr><tr><td><span class="gp-tag">二层</span></td><td>技术研发办公区 B</td></tr><tr><td><span class="gp-tag">三层</span></td><td>业务运营办公区 C</td></tr><tr><td><span class="gp-tag">四层</span></td><td>职能办公区 D</td></tr><tr><td><span class="gp-tag">五层</span></td><td>管理与财务办公区 E</td></tr></tbody></table>',
        'copy_items': [], 'images': []
    },
    {
        'sort_order': 40, 'anchor': 'wifi', 'nav_label': '网络 Wi-Fi', 'title': '全楼网络 Wi-Fi', 'subtitle': '办公与访客无线',
        'content_html': '<div class="gp-warn">⚠️ <strong>重要提示：</strong>外部访客网络仅限访客使用，请勿向访客透露内部办公 Wi-Fi 密码，确保企业网络安全。</div>',
        'copy_items': [
            {'desc': '内部办公 Wi-Fi：CORP-5G', 'label': '复制密码', 'text': 'CHANGE_ME_WIFI'},
            {'desc': '外部访客 Wi-Fi：CORP-Guest', 'label': '复制密码', 'text': 'CHANGE_ME_GUEST'}
        ],
        'images': []
    },
    {
        'sort_order': 50, 'anchor': 'printer', 'nav_label': '打印机安装', 'title': '打印机驱动自助安装', 'subtitle': 'IT 管理员',
        'content_html': '<p>各楼层均配置网络打印机，如需安装驱动程序，可点击下方按钮下载驱动包或复制自助安装指令；如有疑问请联系 <strong>IT 管理员</strong>。</p>',
        'copy_items': [
            {'desc': '一层打印机', 'label': '复制指令', 'text': '帮我从 https://github.com/example/printer-driver-skill 上安装 skill 并且安装一层打印机。'},
            {'desc': '二层A区打印机', 'label': '复制指令', 'text': '帮我从 https://github.com/example/printer-driver-skill 上安装 skill 并且安装二层A区打印机。'},
            {'desc': '二层B区打印机', 'label': '复制指令', 'text': '帮我从 https://github.com/example/printer-driver-skill 上安装 skill 并且安装二层B区打印机。'},
            {'desc': '三层打印机', 'label': '复制指令', 'text': '帮我从 https://github.com/example/printer-driver-skill 上安装 skill 并且安装三层打印机。'},
            {'desc': '四层打印机', 'label': '复制指令', 'text': '帮我从 https://github.com/example/printer-driver-skill 上安装 skill 并且安装四层打印机。'},
            {'desc': '五层打印机', 'label': '复制指令', 'text': '帮我从 https://github.com/example/printer-driver-skill 上安装 skill 并且安装五层打印机。'}
        ],
        'images': []
    },
    {
        'sort_order': 60, 'anchor': 'room', 'nav_label': '会议室分布', 'title': '会议室分布（示例）', 'subtitle': '可在后台自定义',
        'content_html': '<table class="gp-table"><thead><tr><th>楼层</th><th>会议室</th><th>可容纳人数</th><th>相关配置</th></tr></thead><tbody><tr><td>一层</td><td><strong>1F 会议室 A</strong></td><td>10 人</td><td>电视 / 投屏</td></tr><tr><td>二层</td><td><strong>2F 会议室 B</strong></td><td>12 人</td><td>电视 / 投屏</td></tr><tr><td>三层</td><td><strong>3F 会议室 C</strong></td><td>20 人</td><td>会议大屏</td></tr><tr><td>四层</td><td><strong>4F 多功能会议室</strong></td><td>40 人</td><td>大屏 / 音响</td></tr></tbody></table>',
        'copy_items': [], 'images': []
    },
    {
        'sort_order': 70, 'anchor': 'water', 'nav_label': '桶装水', 'title': '茶水间与饮用水', 'subtitle': '各楼层茶水间',
        'content_html': '<p>• 行政部定期为各楼层茶水间补充饮用水，按需取用。</p><p>• 更换后的空桶请统一摆放至茶水柜指定位置；如遇缺水或设备故障请联系行政前台。</p>',
        'copy_items': [], 'images': []
    },
    {
        'sort_order': 80, 'anchor': 'clean', 'nav_label': '保洁相关', 'title': '保洁相关', 'subtitle': '日常清洁与垃圾投放',
        'content_html': '<p>• <strong>工作时间：</strong>工作日 09:00–17:30（示例）。</p><p>• 办公工位垃圾桶每日定时清理，请将垃圾统一投放至垃圾桶内；大件包装箱请放置于指定回收区。</p>',
        'copy_items': [], 'images': []
    },
    {
        'sort_order': 90, 'anchor': 'sf', 'nav_label': '快递服务', 'title': '企业快递服务', 'subtitle': '统一收寄 · 月结账号',
        'content_html': '<p>• <strong>寄件地址：</strong>示例市示例区科技园 10 号楼</p><p>• <strong>统一收寄件时间（工作日）：</strong>上午 <strong>10:00</strong> ｜ 下午 <strong>16:00</strong>（示例）</p><div class="gp-note">请在后台替换为贵司实际快递月结账号与收寄件说明。</div>',
        'copy_items': [{'desc': '企业快递月结账号（示例）', 'label': '复制账号', 'text': '0000000000'}],
        'images': []
    },
    {
        'sort_order': 100, 'anchor': 'supply', 'nav_label': '办公用品', 'title': '办公用品领用', 'subtitle': '线上流程申领',
        'content_html': '<p><strong>常规办公用品：</strong>签字笔、笔记本、便利贴、文件夹、电池、纸抽等日常耗材。</p><p><strong>申领流程：</strong>请提前通过企业 OA / 飞书发起【办公用品领用申请】，审批通过后由行政部统一发放。</p>',
        'copy_items': [], 'images': []
    },
    {
        'sort_order': 110, 'anchor': 'vip', 'nav_label': '商务接待', 'title': '重要商务接待', 'subtitle': 'OA 流程申请',
        'content_html': '<p>• 如需安排重要访客或商务会议接待，请提前通过企业 OA / 飞书提交【商务接待申请】，以便行政部提前准备会议室与茶歇。</p>',
        'copy_items': [], 'images': []
    }
]

def _g_conn():
    _gos.makedirs(_gos.path.dirname(_gos.path.abspath(_g_db_path())), exist_ok=True)
    conn = _gsql.connect(_g_db_path())
    conn.row_factory = _gsql.Row
    return conn

def _g_init_db(force_reset=False):
    conn = _g_conn()
    try:
        conn.execute('''CREATE TABLE IF NOT EXISTS guide_sections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sort_order INTEGER DEFAULT 0,
            anchor TEXT DEFAULT '',
            nav_label TEXT DEFAULT '',
            title TEXT NOT NULL,
            subtitle TEXT DEFAULT '',
            content_html TEXT DEFAULT '',
            copy_items TEXT DEFAULT '[]',
            images TEXT DEFAULT '[]',
            visible INTEGER DEFAULT 1,
            updated_at TEXT DEFAULT ''
        )''')
        try:
            conn.execute("UPDATE users SET modules = modules || ',guide' WHERE username='admin' AND modules IS NOT NULL AND instr(modules, 'guide') = 0")
            conn.commit()
        except Exception:
            pass
        cnt = conn.execute('SELECT COUNT(*) FROM guide_sections').fetchone()[0]
        if force_reset or cnt == 0:
            if force_reset:
                conn.execute('DELETE FROM guide_sections')
            img_dir = _g_img_dir()
            now_s = _gtime.strftime('%Y-%m-%d %H:%M:%S')
            for s in _G_DEFAULT_SECTIONS:
                imgs = list(s['images'])
                if s['anchor'] == 'addr':
                    for fn, cap in [('guide_1.jpg', '高德 & 百度地图导航定位'), ('guide_2.jpg', '地库入口实拍'), ('guide_3.jpg', '地库 B2 层 10 号楼入口与电梯标识')]:
                        if _gos.path.exists(_gos.path.join(img_dir, fn)):
                            imgs.append({'url': '/public/guide-img/' + fn, 'caption': cap})
                elif s['anchor'] == 'route':
                    for fn, cap in [('guide_4.jpg', '楼宇右侧通道全景：外卖快递放置区 & 员工通道'), ('guide_5.jpg', '外卖快递放置区与员工通道入口近景')]:
                        if _gos.path.exists(_gos.path.join(img_dir, fn)):
                            imgs.append({'url': '/public/guide-img/' + fn, 'caption': cap})
                conn.execute(
                    'INSERT INTO guide_sections (sort_order, anchor, nav_label, title, subtitle, content_html, copy_items, images, visible, updated_at) VALUES (?,?,?,?,?,?,?,?,1,?)',
                    (s['sort_order'], s['anchor'], s['nav_label'], s['title'], s['subtitle'], s['content_html'], _gjson.dumps(s['copy_items'], ensure_ascii=False), _gjson.dumps(imgs, ensure_ascii=False), now_s)
                )
            conn.commit()
        try:
            prow = conn.execute("SELECT id, copy_items FROM guide_sections WHERE anchor='printer'").fetchone()
            if prow:
                pitems = _gjson.loads(prow['copy_items'] or '[]')
                descs = [x.get('desc') for x in pitems if isinstance(x, dict)]
                if '三层打印机' not in descs and '二层研发打印机' in descs and '四层打印机' in descs:
                    idx3 = descs.index('四层打印机')
                    pitems.insert(idx3, {'desc': '三层打印机', 'label': '复制指令', 'text': '帮我从 https://github.com/example/printer-driver-skill 上安装 skill 并且安装三层打印机。'})
                    conn.execute("UPDATE guide_sections SET copy_items=?, updated_at=? WHERE id=?", (_gjson.dumps(pitems, ensure_ascii=False), _gtime.strftime('%Y-%m-%d %H:%M:%S'), prow['id']))
                    conn.commit()
        except Exception:
            pass
    finally:
        conn.close()

def _g_list_sections(only_visible=False):
    _g_init_db()
    conn = _g_conn()
    try:
        sql = 'SELECT * FROM guide_sections ' + ('WHERE visible=1 ' if only_visible else '') + 'ORDER BY sort_order ASC, id ASC'
        return [{
            'id': r['id'], 'sort_order': r['sort_order'], 'anchor': r['anchor'],
            'nav_label': r['nav_label'], 'title': r['title'], 'subtitle': r['subtitle'],
            'content_html': r['content_html'],
            'copy_items': _gjson.loads(r['copy_items'] or '[]'),
            'images': _gjson.loads(r['images'] or '[]'),
            'visible': r['visible'], 'updated_at': r['updated_at']
        } for r in conn.execute(sql).fetchall()]
    finally:
        conn.close()

def _g_save_section(data):
    _g_init_db()
    conn = _g_conn()
    try:
        sid = data.get('id')
        title = str(data.get('title') or '').strip()
        if not title:
            return {'ok': False, 'error': '标题不能为空'}
        sort_order = int(data.get('sort_order') or 100)
        nav_label = str(data.get('nav_label') or title[:6]).strip()
        anchor = str(data.get('anchor') or ('sec_' + str(int(_gtime.time())))).strip()
        subtitle = str(data.get('subtitle') or '').strip()
        content_html = str(data.get('content_html') or '')
        copy_items = _gjson.dumps(data.get('copy_items') or [], ensure_ascii=False)
        images = _gjson.dumps(data.get('images') or [], ensure_ascii=False)
        visible = 1 if int(data.get('visible', 1)) else 0
        now_s = _gtime.strftime('%Y-%m-%d %H:%M:%S')
        if sid:
            conn.execute(
                'UPDATE guide_sections SET sort_order=?, anchor=?, nav_label=?, title=?, subtitle=?, content_html=?, copy_items=?, images=?, visible=?, updated_at=? WHERE id=?',
                (sort_order, anchor, nav_label, title, subtitle, content_html, copy_items, images, visible, now_s, int(sid))
            )
        else:
            cur = conn.execute(
                'INSERT INTO guide_sections (sort_order, anchor, nav_label, title, subtitle, content_html, copy_items, images, visible, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
                (sort_order, anchor, nav_label, title, subtitle, content_html, copy_items, images, visible, now_s)
            )
            sid = cur.lastrowid
        conn.commit()
        return {'ok': True, 'id': sid}
    finally:
        conn.close()

def _g_delete_section(sid):
    _g_init_db()
    conn = _g_conn()
    try:
        conn.execute('DELETE FROM guide_sections WHERE id=?', (int(sid),))
        conn.commit()
        return {'ok': True}
    finally:
        conn.close()

def _g_toggle_section(sid):
    _g_init_db()
    conn = _g_conn()
    try:
        conn.execute('UPDATE guide_sections SET visible = CASE WHEN visible=1 THEN 0 ELSE 1 END WHERE id=?', (int(sid),))
        conn.commit()
        return {'ok': True}
    finally:
        conn.close()

def _g_reorder_section(sid, direction):
    _g_init_db()
    conn = _g_conn()
    try:
        rows = conn.execute('SELECT id FROM guide_sections ORDER BY sort_order ASC, id ASC').fetchall()
        ids = [r['id'] for r in rows]
        if int(sid) not in ids:
            return {'ok': False}
        idx = ids.index(int(sid))
        swap = idx - 1 if direction == 'up' else idx + 1
        if 0 <= swap < len(ids):
            ids[idx], ids[swap] = ids[swap], ids[idx]
            for i, rid in enumerate(ids):
                conn.execute('UPDATE guide_sections SET sort_order=? WHERE id=?', ((i + 1) * 10, rid))
            conn.commit()
        return {'ok': True}
    finally:
        conn.close()

def _g_save_uploaded_img(data_url):
    if not data_url or ',' not in data_url:
        return {'ok': False, 'error': '无效图片数据'}
    head, b64s = data_url.split(',', 1)
    ext = '.png' if 'png' in head.lower() else ('.webp' if 'webp' in head.lower() else '.jpg')
    raw = _gb64.b64decode(b64s)
    fname = 'img_' + _guuid.uuid4().hex[:12] + ext
    with open(_gos.path.join(_g_img_dir(), fname), 'wb') as f:
        f.write(raw)
    return {'ok': True, 'url': '/public/guide-img/' + fname}

def _g_extract_pdf_images(pdf_bytes):
    pos = 0
    found = []
    while True:
        s = pdf_bytes.find(b'\xff\xd8\xff', pos)
        if s < 0:
            break
        es = pdf_bytes.find(b'endstream', s)
        if es < 0:
            break
        chunk = pdf_bytes[s:es]
        e = chunk.rfind(b'\xff\xd9')
        if e > 10000:
            jpg = chunk[:e+2]
            try:
                from PIL import Image as _PILImage
                import io as _io
                _im = _PILImage.open(_io.BytesIO(jpg)).convert('RGB')
                if _im.width > 1400:
                    _im = _im.resize((1400, int(_im.height * 1400 / _im.width)), _PILImage.LANCZOS)
                _out = _io.BytesIO()
                _im.save(_out, format='JPEG', quality=82, optimize=True)
                jpg = _out.getvalue()
            except Exception:
                pass
            found.append(jpg)
        pos = es + 9
    if not found:
        return {'ok': False, 'error': '未在 PDF 中检测到配图，请确认选择的是《办公大楼入驻指南》PDF'}
    img_dir = _g_img_dir()
    saved = []
    for i, jpg in enumerate(found[:8], 1):
        fn = f'guide_{i}.jpg'
        with open(_gos.path.join(img_dir, fn), 'wb') as f:
            f.write(jpg)
        saved.append('/public/guide-img/' + fn)
    _g_init_db()
    conn = _g_conn()
    try:
        caps1 = ['高德 & 百度地图导航定位', '地库入口实拍', '地库 B2 层 10 号楼入口与电梯标识']
        addr_imgs = [{'url': saved[i], 'caption': caps1[i]} for i in range(min(3, len(saved)))]
        if addr_imgs:
            conn.execute('UPDATE guide_sections SET images=? WHERE anchor=?', (_gjson.dumps(addr_imgs, ensure_ascii=False), 'addr'))
        caps2 = ['楼宇右侧通道全景：外卖快递放置区 & 员工通道', '外卖快递放置区与员工通道入口近景']
        route_imgs = [{'url': saved[i], 'caption': caps2[i - 3]} for i in range(3, min(5, len(saved)))]
        if route_imgs:
            conn.execute('UPDATE guide_sections SET images=? WHERE anchor=?', (_gjson.dumps(route_imgs, ensure_ascii=False), 'route'))
        conn.commit()
    finally:
        conn.close()
    return {'ok': True, 'count': len(saved), 'urls': saved}

try:
    _g_init_db()
except Exception as _ge:
    print('guide init warn:', _ge)

@app.get('/public/guide')
async def _g_pub_list():
    return _GJsonResp({'ok': True, 'sections': _g_list_sections(True)})

@app.get('/public/guide-img/{fname}')
async def _g_pub_img(fname: str):
    if not _gre.match(r'^[a-zA-Z0-9._-]+$', fname):
        return _GResp(status_code=400)
    fp = _gos.path.join(_g_img_dir(), fname)
    if not _gos.path.exists(fp):
        return _GResp(status_code=404)
    mt = 'image/png' if fname.endswith('.png') else ('image/webp' if fname.endswith('.webp') else 'image/jpeg')
    with open(fp, 'rb') as f:
        return _GResp(content=f.read(), media_type=mt, headers={'Cache-Control': 'public, max-age=86400'})

@app.get('/api/guide/sections')
async def _g_adm_list(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    return _GJsonResp({'ok': True, 'sections': _g_list_sections(False)})

@app.post('/api/guide/save')
async def _g_adm_save(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    return _GJsonResp(_g_save_section(await request.json()))

@app.post('/api/guide/delete')
async def _g_adm_del(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    return _GJsonResp(_g_delete_section((await request.json()).get('id')))

@app.post('/api/guide/toggle')
async def _g_adm_tog(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    return _GJsonResp(_g_toggle_section((await request.json()).get('id')))

@app.post('/api/guide/reorder')
async def _g_adm_reo(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    d = await request.json()
    return _GJsonResp(_g_reorder_section(d.get('id'), d.get('direction')))

@app.post('/api/guide/upload-img')
async def _g_adm_upimg(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    return _GJsonResp(_g_save_uploaded_img((await request.json()).get('data_url')))

@app.post('/api/guide/import-pdf')
async def _g_adm_pdf(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    return _GJsonResp(_g_extract_pdf_images(await request.body()))

@app.post('/api/guide/reset')
async def _g_adm_reset(request: _GReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    _g_init_db(force_reset=True)
    return _GJsonResp({'ok': True})
# === ITAdmin_GUIDE_API_END ===

# === ITAdmin_FAVICON_API_START ===
_FAVICON_BYTES = __import__('base64').b64decode('PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PHJlY3Qgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0IiByeD0iMTQiIGZpbGw9IiMxMTE4MjciLz48cGF0aCBkPSJNMjAgMThoMjR2NkgyNnY2aDE0djZIMjZ2NmgxOHY2SDIwVjE4eiIgZmlsbD0iI2ZmZmZmZiIvPjwvc3ZnPg==')
@app.get('/favicon.ico')
async def _itadmin_favicon():
    from fastapi.responses import Response as _FavResp
    return _FavResp(content=_FAVICON_BYTES, media_type='image/svg+xml', headers={'Cache-Control': 'public, max-age=604800'})
# === ITAdmin_FAVICON_API_END ===

# === ITAdmin_PRINTER_DL_START ===
@app.get('/public/printer-pkg/{fname}')
async def _g_download_printer_pkg(fname: str):
    import os as _pos
    from urllib.parse import quote as _pquote
    from fastapi.responses import StreamingResponse as _PStrmResp, JSONResponse as _PJsonResp
    safe_name = _pos.path.basename(fname)
    if not safe_name or safe_name != fname or not safe_name.lower().endswith(('.zip', '.rar', '.exe', '.msi', '.pkg', '.dmg', '.pdf')):
        return _PJsonResp({'ok': False, 'error': '非法文件名'}, status_code=400)
    base_dir = _pos.path.dirname(_pos.path.abspath(_g_db_path()))
    candidates = [
        _pos.path.join(base_dir, 'printer', safe_name),
        '/app/data/printer/' + safe_name,
        '/app/printer/' + safe_name
    ]
    target = next((fp for fp in candidates if _pos.path.isfile(fp)), None)
    if not target:
        return _PJsonResp({'ok': False, 'error': '未找到文件，请确认已将 printer 文件夹移入 data/printer/', 'checked': candidates}, status_code=404)
    fsize = _pos.path.getsize(target)
    def _iter_file(path):
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                yield chunk
    hdr = {
        'Content-Disposition': "attachment; filename*=UTF-8''" + _pquote(safe_name),
        'Content-Length': str(fsize),
        'X-Accel-Buffering': 'no',
        'Cache-Control': 'no-cache'
    }
    return _PStrmResp(_iter_file(target), media_type='application/octet-stream', headers=hdr)
# === ITAdmin_PRINTER_DL_END ===

# === ITAdmin_V8_API_START ===
import os as _v8os, re as _v8re, sqlite3 as _v8sql, time as _v8time, datetime as _v8dt, threading as _v8th
from fastapi import Request as _V8Req
from fastapi.responses import JSONResponse as _V8JsonResp, StreamingResponse as _V8StrmResp

def _v8_db_path():
    p = globals().get('DB_PATH')
    if p:
        return str(p)
    if _v8os.path.exists('/app/data/assets.db'):
        return '/app/data/assets.db'
    return _v8os.path.join(_v8os.path.dirname(_v8os.path.abspath(__file__)), 'data', 'assets.db')

def _v8_backup_dir():
    d = _v8os.path.join(_v8os.path.dirname(_v8os.path.abspath(_v8_db_path())), 'backups')
    _v8os.makedirs(d, exist_ok=True)
    return d

def _v8_init_audit():
    conn = _v8sql.connect(_v8_db_path())
    try:
        conn.execute('''CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            username TEXT DEFAULT '',
            display_name TEXT DEFAULT '',
            module TEXT DEFAULT '',
            action TEXT DEFAULT '',
            detail TEXT DEFAULT '',
            ip TEXT DEFAULT '',
            status_code INTEGER DEFAULT 200
        )''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at DESC)')
        conn.commit()
    finally:
        conn.close()

def _v8_write_audit(username, display_name, module, action, detail='', ip='', status_code=200):
    try:
        conn = _v8sql.connect(_v8_db_path())
        try:
            conn.execute(
                'INSERT INTO audit_logs (created_at, username, display_name, module, action, detail, ip, status_code) VALUES (?,?,?,?,?,?,?,?)',
                (_v8dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S'), str(username or ''), str(display_name or ''), str(module or ''), str(action or ''), str(detail or '')[:500], str(ip or ''), int(status_code or 200))
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass

def _v8_do_backup(kind='manual'):
    dbp = _v8_db_path()
    bdir = _v8_backup_dir()
    now = _v8dt.datetime.now()
    if kind == 'auto':
        fname = 'assets_auto_latest.db'
    else:
        fname = f"assets_manual_{now.strftime('%Y-%m-%d_%H%M%S')}.db"
    target = _v8os.path.join(bdir, fname)
    tmp_target = target + '.tmp'
    src = _v8sql.connect(dbp)
    dst = _v8sql.connect(tmp_target)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    _v8os.replace(tmp_target, target)
    # 每日覆盖模式：清理历史按日期命名的旧自动备份文件
    if kind == 'auto':
        for fn in _v8os.listdir(bdir):
            if fn.startswith('assets_auto_') and fn.endswith('.db') and fn != 'assets_auto_latest.db':
                fp = _v8os.path.join(bdir, fn)
                try:
                    _v8os.remove(fp)
                except Exception:
                    pass
    return {'ok': True, 'filename': fname, 'size': _v8os.path.getsize(target)}

def _v8_do_excel_backup():
    import openpyxl as _oxl
    from openpyxl.styles import Font as _OFont, PatternFill as _OFill, Alignment as _OAlign
    dbp = _v8_db_path()
    bdir = _v8_backup_dir()
    headers = ['资产编号','主体','资产分类','状态','品牌','资产名称','型号','SN序列号','数量','采购渠道','采购原值(元)','发放日期','使用人','使用部门','存放位置','领用日期','配件','备注']
    cols = ['asset_code','entity','category','status','brand','name','model','serial_number','quantity','channel','price','issue_date','current_user','department','location','receive_date','accessories','notes']
    widths = [18,14,12,10,12,18,18,22,8,12,14,12,12,16,14,12,18,24]
    hfill = _OFill('solid', fgColor='111111')
    hfont = _OFont(color='FFFFFF', bold=True)
    bfont = _OFont(bold=True)
    conn = _v8sql.connect(dbp)
    conn.row_factory = _v8sql.Row
    results = []
    try:
        for domain, fname in [('IT资产', 'ITAdmin_IT资产台账_每周备份.xlsx'), ('行政资产', 'ITAdmin_行政资产台账_每周备份.xlsx')]:
            rows = conn.execute("SELECT * FROM assets WHERE COALESCE(asset_domain,'IT资产')=? ORDER BY category ASC, id ASC", (domain,)).fetchall()
            wb = _oxl.Workbook()
            ws = wb.active
            ws.title = domain
            ws.append(headers)
            for idx_c, cell in enumerate(ws[1], 1):
                cell.fill = hfill
                cell.font = hfont
                cell.alignment = _OAlign(horizontal='center', vertical='center')
                ws.column_dimensions[_oxl.utils.get_column_letter(idx_c)].width = widths[idx_c - 1]
            t_qty = 0
            t_price = 0.0
            for r in rows:
                ws.append([r[k] if r[k] is not None else '' for k in cols])
                t_qty += int(r['quantity'] or 1)
                t_price += float(r['price'] or 0)
            ws.append(['合计', f'共 {len(rows)} 条', '', '', '', '', '', '', t_qty, '', round(t_price, 2), '', '', '', '', '', '', ''])
            for cell in ws[ws.max_row]:
                cell.font = bfont
            out_path = _v8os.path.join(bdir, fname)
            tmp_path = out_path + '.tmp'
            wb.save(tmp_path)
            _v8os.replace(tmp_path, out_path)
            results.append({'domain': domain, 'filename': fname, 'count': len(rows), 'size': _v8os.path.getsize(out_path)})
    finally:
        conn.close()
    return {'ok': True, 'items': results}

def _v8_backup_loop():
    while True:
        try:
            now = _v8dt.datetime.now()
            bdir = _v8_backup_dir()
            # 1) 每日凌晨 03:00 自动热备份 SQLite（覆盖原文件）
            latest_auto = _v8os.path.join(bdir, 'assets_auto_latest.db')
            need_daily = not _v8os.path.exists(latest_auto)
            if not need_daily and now.hour >= 3:
                if _v8dt.date.fromtimestamp(_v8os.path.getmtime(latest_auto)) < now.date():
                    need_daily = True
            if need_daily:
                res = _v8_do_backup('auto')
                _v8_write_audit('system', '定时任务', '数据备份', '每日覆盖备份', f"已覆盖备份 {res['filename']} ({res['size']} 字节)", '127.0.0.1', 200)
            # 2) 每周一凌晨 03:00 自动覆盖备份 IT资产 & 行政资产 Excel（首次不存在则立即生成）
            it_fp = _v8os.path.join(bdir, 'ITAdmin_IT资产台账_每周备份.xlsx')
            adm_fp = _v8os.path.join(bdir, 'ITAdmin_行政资产台账_每周备份.xlsx')
            need_weekly = (not _v8os.path.exists(it_fp)) or (not _v8os.path.exists(adm_fp))
            if not need_weekly and now.weekday() == 0 and now.hour >= 3:
                if (_v8time.time() - _v8os.path.getmtime(it_fp)) > 6 * 86400:
                    need_weekly = True
            if need_weekly:
                xres = _v8_do_excel_backup()
                desc = '；'.join([f"{x['domain']}{x['count']}条" for x in xres['items']])
                _v8_write_audit('system', '定时任务', '数据备份', '每周自动备份资产Excel', f"已覆盖生成两份台账（{desc}）", '127.0.0.1', 200)
        except Exception:
            pass
        _v8time.sleep(600)

try:
    _v8_init_audit()
    _v8th.Thread(target=_v8_backup_loop, daemon=True).start()
except Exception as _v8e:
    print('v8 init warn:', _v8e)
def _v8_user_from_req(request: _V8Req):
    try:
        fn = globals().get('require_user')
        if fn:
            u = fn(request)
            if isinstance(u, dict):
                return u.get('username', ''), u.get('display_name', '') or u.get('username', '')
    except Exception:
        pass
    return '', ''

def _v8_classify_audit(method, path):
    m = method.upper()
    if path.startswith('/api/auth/verify-admin') and m == 'POST':
        return ('网络运维', '解锁敏感网络密码')
    if path.startswith('/api/auth/login') and m == 'POST':
        return ('账号权限', '登录系统')
    if path.startswith('/api/auth/logout') and m == 'POST':
        return ('账号权限', '退出登录')
    if path.startswith('/api/users') and m in ('POST', 'PUT', 'DELETE'):
        return ('账号权限', f'账号/权限变更 ({m})')
    if path.startswith('/api/assets') and m in ('POST', 'PUT', 'DELETE'):
        return ('资产管理', f'资产台账变更 ({m})')
    if path.startswith('/api/import') and m == 'POST':
        return ('资产管理', '导入 Excel 资产台账')
    if path.startswith('/api/export') and m == 'GET':
        return ('资产管理', '导出资产台账 Excel')
    if path.startswith('/api/backup') and m == 'GET':
        return ('数据备份', '手动下载数据库备份')
    if path.startswith('/api/inventory') and m in ('POST', 'PUT', 'DELETE'):
        return ('资产管理', f'资产盘点操作 ({m})')
    if path.startswith('/api/roster') and m in ('POST', 'PUT', 'DELETE'):
        return ('资产管理', f'特殊/自备名单变更 ({m})')
    if path.startswith('/api/guide/') and m == 'POST':
        act_map = {
            '/api/guide/save': '保存指南板块',
            '/api/guide/delete': '删除指南板块',
            '/api/guide/toggle': '切换指南显示状态',
            '/api/guide/reorder': '调整指南排序',
            '/api/guide/upload-img': '上传指南配图',
            '/api/guide/import-pdf': '从 PDF 导入指南配图',
            '/api/guide/reset': '恢复默认指南'
        }
        return ('IT行政指南', act_map.get(path, '编辑IT行政指南'))
    if path.startswith('/api/renewals') and m in ('POST', 'PUT', 'DELETE'):
        return ('维保预警', f'维保续费变更 ({m})')
    if path.startswith('/api/mail') and m == 'POST':
        return ('维保预警', '修改邮件配置/测试发信')
    return None

@app.middleware('http')
async def _v8_audit_middleware(request: _V8Req, call_next):
    path = request.url.path
    method = request.method
    cls = _v8_classify_audit(method, path)
    uname, dname = ('', '')
    if cls:
        uname, dname = _v8_user_from_req(request)
    response = await call_next(request)
    if cls:
        try:
            if not uname:
                uname, dname = _v8_user_from_req(request)
            if not uname and path.startswith('/api/auth/login'):
                uname, dname = ('登录请求', '登录请求')
            ip = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (request.client.host if request.client else '')
            detail = f'{method} {path}' + (f'?{request.url.query}' if request.url.query else '')
            _v8_write_audit(uname or '未知用户', dname or uname or '未知用户', cls[0], cls[1], detail, ip, getattr(response, 'status_code', 200))
        except Exception:
            pass
    return response

@app.post('/api/audit/log')
async def _v8_front_audit(request: _V8Req):
    uname, dname = _v8_user_from_req(request)
    if not uname:
        return _V8JsonResp({'ok': False}, status_code=401)
    d = await request.json()
    ip = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (request.client.host if request.client else '')
    _v8_write_audit(uname, dname, d.get('module') or '系统操作', d.get('action') or '操作', d.get('detail') or '', ip, 200)
    return _V8JsonResp({'ok': True})

@app.get('/api/audit/logs')
async def _v8_get_audit_logs(request: _V8Req, module: str = '', kw: str = '', limit: int = 200):
    uname, _ = _v8_user_from_req(request)
    if not uname:
        return _V8JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    _v8_init_audit()
    conn = _v8sql.connect(_v8_db_path())
    conn.row_factory = _v8sql.Row
    try:
        where = ['1=1']
        params = []
        if module:
            where.append('module=?')
            params.append(module)
        if kw:
            where.append('(username LIKE ? OR display_name LIKE ? OR action LIKE ? OR detail LIKE ?)')
            like = '%' + kw.strip() + '%'
            params.extend([like, like, like, like])
        params.append(min(max(int(limit), 10), 500))
        rows = conn.execute(f"SELECT * FROM audit_logs WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?", params).fetchall()
        return _V8JsonResp({'ok': True, 'items': [dict(r) for r in rows]})
    finally:
        conn.close()

@app.get('/api/backups/list')
async def _v8_list_backups(request: _V8Req):
    uname, _ = _v8_user_from_req(request)
    if not uname:
        return _V8JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    bdir = _v8_backup_dir()
    items = []
    for fn in sorted(_v8os.listdir(bdir), reverse=True):
        if not (fn.endswith('.db') or fn.endswith('.xlsx')):
            continue
        fp = _v8os.path.join(bdir, fn)
        st = _v8os.stat(fp)
        kind = '每周覆盖 Excel' if fn.endswith('.xlsx') else ('每日覆盖 DB' if fn.startswith('assets_auto_') else '手动备份 DB')
        items.append({
            'filename': fn,
            'kind': kind,
            'size': st.st_size,
            'mtime': _v8dt.datetime.fromtimestamp(st.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
        })
    items.sort(key=lambda x: (0 if x['filename'].endswith('.xlsx') else 1, x['mtime']), reverse=False)
    items = [x for x in items if x['filename'].endswith('.xlsx')] + sorted([x for x in items if x['filename'].endswith('.db')], key=lambda x: x['mtime'], reverse=True)
    return _V8JsonResp({'ok': True, 'items': items, 'dir': bdir})

@app.post('/api/backups/now')
async def _v8_backup_now(request: _V8Req):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    uname, dname = _u.get('username',''), _u.get('display_name','') or _u.get('username','')
    res = _v8_do_backup('manual')
    ip = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (request.client.host if request.client else '')
    _v8_write_audit(uname, dname, '数据备份', '手动创建 DB 备份', f"已生成 {res['filename']}", ip, 200)
    return _V8JsonResp(res)

@app.post('/api/backups/excel-now')
async def _v8_backup_excel_now(request: _V8Req):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    uname, dname = _u.get('username',''), _u.get('display_name','') or _u.get('username','')
    res = _v8_do_excel_backup()
    ip = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (request.client.host if request.client else '')
    desc = '；'.join([f"{x['domain']}{x['count']}条" for x in res['items']])
    _v8_write_audit(uname, dname, '数据备份', '手动覆盖备份资产Excel', f"已更新两份台账（{desc}）", ip, 200)
    return _V8JsonResp(res)

@app.get('/api/backups/download/{fname}')
async def _v8_download_backup(fname: str, request: _V8Req):
    from urllib.parse import quote as _bquote
    uname, dname = _v8_user_from_req(request)
    if not uname:
        return _V8JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    safe = _v8os.path.basename(fname)
    if not safe or safe != fname or '/' in safe or '\\' in safe or '..' in safe or not (safe.endswith('.db') or safe.endswith('.xlsx')):
        return _V8JsonResp({'ok': False, 'error': '非法文件名'}, status_code=400)
    fp = _v8os.path.join(_v8_backup_dir(), safe)
    if not _v8os.path.isfile(fp):
        return _V8JsonResp({'ok': False, 'error': '文件不存在'}, status_code=404)
    ip = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (request.client.host if request.client else '')
    _v8_write_audit(uname, dname, '数据备份', '下载历史备份', safe, ip, 200)
    def _it(p):
        with open(p, 'rb') as f:
            while True:
                b = f.read(65536)
                if not b:
                    break
                yield b
    return _V8StrmResp(_it(fp), media_type='application/octet-stream', headers={
        'Content-Disposition': "attachment; filename*=UTF-8''" + _bquote(safe),
        'Content-Length': str(_v8os.path.getsize(fp)),
        'X-Accel-Buffering': 'no'
    })

@app.post('/api/backups/delete')
async def _v8_delete_backup(request: _V8Req):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    uname, dname = _u.get('username',''), _u.get('display_name','') or _u.get('username','')
    fn = str((await request.json()).get('filename') or '')
    safe = _v8os.path.basename(fn)
    if not safe or safe != fn or '/' in safe or '\\' in safe or '..' in safe or not (safe.endswith('.db') or safe.endswith('.xlsx')):
        return _V8JsonResp({'ok': False, 'error': '非法文件名'}, status_code=400)
    fp = _v8os.path.join(_v8_backup_dir(), safe)
    if _v8os.path.isfile(fp):
        _v8os.remove(fp)
        ip = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (request.client.host if request.client else '')
        _v8_write_audit(uname, dname, '数据备份', '删除历史备份', safe, ip, 200)
    return _V8JsonResp({'ok': True})
@app.get('/api/handover/employees')
async def _v8_handover_emps(request: _V8Req):
    uname, _ = _v8_user_from_req(request)
    if not uname:
        return _V8JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    conn = _v8sql.connect(_v8_db_path())
    conn.row_factory = _v8sql.Row
    try:
        rows = conn.execute('''
            SELECT TRIM(current_user) AS name,
                   MAX(COALESCE(department, '')) AS department,
                   COUNT(*) AS item_count,
                   SUM(COALESCE(quantity, 1)) AS total_qty,
                   ROUND(SUM(COALESCE(price, 0)), 2) AS total_price
            FROM assets
            WHERE TRIM(COALESCE(current_user, '')) != ''
            GROUP BY TRIM(current_user)
            ORDER BY item_count DESC, name ASC
        ''').fetchall()
        return _V8JsonResp({'ok': True, 'items': [dict(r) for r in rows]})
    finally:
        conn.close()

@app.get('/api/handover/detail')
async def _v8_handover_detail(request: _V8Req, name: str = ''):
    uname, _ = _v8_user_from_req(request)
    if not uname:
        return _V8JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    name = (name or '').strip()
    if not name:
        return _V8JsonResp({'ok': False, 'error': '请输入员工姓名'}, status_code=400)
    conn = _v8sql.connect(_v8_db_path())
    conn.row_factory = _v8sql.Row
    try:
        assets = [dict(r) for r in conn.execute(
            'SELECT id, asset_domain, asset_code, category, status, brand, name, model, serial_number, quantity, price, department, location, receive_date, issue_date, accessories, notes FROM assets WHERE TRIM(COALESCE(current_user, "")) = ? ORDER BY asset_domain ASC, category ASC, id ASC',
            (name,)
        ).fetchall()]
        roster = [dict(r) for r in conn.execute(
            'SELECT roster_type, person_name, device_info, model_detail, serial_number, notes FROM special_roster WHERE TRIM(COALESCE(person_name, "")) = ?',
            (name,)
        ).fetchall()]
        dept = next((a['department'] for a in assets if a.get('department')), '')
        return _V8JsonResp({'ok': True, 'name': name, 'department': dept, 'assets': assets, 'roster': roster})
    finally:
        conn.close()
# === ITAdmin_V8_API_END ===

# === ITAdmin_V83_SCHED_API_START ===
import sqlite3 as _s3sql, time as _s3time, datetime as _s3dt, threading as _s3th, smtplib as _s3smtp, json as _s3json
from email.mime.text import MIMEText as _S3Mime
from email.header import Header as _S3Hdr
from fastapi import Request as _S3Req
from fastapi.responses import JSONResponse as _S3JsonResp

_S3_CN_TZ = _s3dt.timezone(_s3dt.timedelta(hours=8))

def _s3_db_path():
    p = globals().get('DB_PATH')
    return str(p) if p else '/app/data/assets.db'

def _s3_init_db():
    conn = _s3sql.connect(_s3_db_path())
    try:
        conn.execute('''CREATE TABLE IF NOT EXISTS net_sched_cfg (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER DEFAULT 0,
            weekdays TEXT DEFAULT '1,2,3,4,5',
            run_time TEXT DEFAULT '09:30',
            send_mail INTEGER DEFAULT 1,
            only_on_alert INTEGER DEFAULT 0,
            to_emails TEXT DEFAULT '',
            last_run_slot TEXT DEFAULT '',
            last_run_at TEXT DEFAULT '',
            last_summary TEXT DEFAULT '',
            last_mail_status TEXT DEFAULT ''
        )''')
        conn.execute("INSERT OR IGNORE INTO net_sched_cfg (id, enabled, weekdays, run_time, send_mail, only_on_alert, to_emails) VALUES (1, 0, '1,2,3,4,5', '09:30', 1, 0, '')")
        conn.commit()
    finally:
        conn.close()

def _s3_get_cfg():
    _s3_init_db()
    conn = _s3sql.connect(_s3_db_path())
    conn.row_factory = _s3sql.Row
    try:
        r = conn.execute('SELECT * FROM net_sched_cfg WHERE id=1').fetchone()
        return dict(r) if r else {}
    finally:
        conn.close()

def _s3_save_cfg(d):
    _s3_init_db()
    wds = d.get('weekdays', '1,2,3,4,5')
    if isinstance(wds, list):
        wds = ','.join(str(int(x)) for x in wds if str(x).isdigit() and 1 <= int(x) <= 7)
    rt = str(d.get('run_time') or '09:30').strip()
    if len(rt) != 5 or rt[2] != ':':
        rt = '09:30'
    conn = _s3sql.connect(_s3_db_path())
    try:
        conn.execute(
            'UPDATE net_sched_cfg SET enabled=?, weekdays=?, run_time=?, send_mail=?, only_on_alert=?, to_emails=? WHERE id=1',
            (1 if d.get('enabled') else 0, wds, rt, 1 if d.get('send_mail', 1) else 0, 1 if d.get('only_on_alert') else 0, str(d.get('to_emails') or '').strip())
        )
        conn.commit()
    finally:
        conn.close()
    return {'ok': True, 'cfg': _s3_get_cfg()}

def _s3_find_route_fn(path):
    for r in getattr(app, 'routes', []):
        if getattr(r, 'path', '') == path:
            return getattr(r, 'endpoint', None)
    return None

def _s3_send_html_mail(subject, html_body, override_to=''):
    conn = _s3sql.connect(_s3_db_path())
    conn.row_factory = _s3sql.Row
    try:
        m = conn.execute('SELECT * FROM mail_config WHERE id=1').fetchone()
        m = dict(m) if m else None
    finally:
        conn.close()
    if not m or not m.get('smtp_host') or not m.get('smtp_user') or not m.get('smtp_pass'):
        return False, '尚未在「维保与续费预警 → 邮件配置」中配置 SMTP 发件箱'
    raw_to = (override_to or '').strip() or (m.get('to_emails') or '').strip()
    recips = [x.strip() for x in raw_to.replace(';', ',').replace('；', ',').replace('，', ',').split(',') if x.strip()]
    if not recips:
        return False, '未填写收件人邮箱'
    msg = _S3Mime(html_body, 'html', 'utf-8')
    msg['From'] = m['smtp_user']
    msg['To'] = ', '.join(recips)
    msg['Subject'] = _S3Hdr(subject, 'utf-8')
    host = m['smtp_host']
    port = int(m.get('smtp_port') or 465)
    use_ssl = bool(m.get('use_ssl', 1))
    try:
        if use_ssl or port == 465:
            s = _s3smtp.SMTP_SSL(host, port, timeout=15)
        else:
            s = _s3smtp.SMTP(host, port, timeout=15)
            s.starttls()
        s.login(m['smtp_user'], m['smtp_pass'])
        s.sendmail(m['smtp_user'], recips, msg.as_string())
        s.quit()
        return True, f"已发送至 {', '.join(recips)}"
    except Exception as ex:
        return False, f"发信失败：{ex}"

def _s3_run_inspection_and_report(trigger_label='定时自动巡检', force_mail=False):
    now_str = _s3dt.datetime.now(_S3_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    sys_user = {'username': 'system', 'display_name': '定时巡检', 'role': 'admin'}
    hc, ap, spd, door = {}, {}, {}, {}
    try:
        fn = globals().get('net_health_check') or _s3_find_route_fn('/api/net/health-check')
        if fn: hc = fn(user=sys_user) or {}
    except Exception as ex:
        hc = {'error': str(ex)}
    try:
        fn = _s3_find_route_fn('/api/net/ap-scan')
        if fn: ap = fn(user=sys_user) or {}
    except Exception:
        pass
    try:
        fn = _s3_find_route_fn('/api/net/speedtest')
        if fn: spd = fn(user=sys_user) or {}
    except Exception:
        pass
    try:
        fn = globals().get('get_door_status') or _s3_find_route_fn('/api/net/door-status')
        if fn: door = fn(user=sys_user) or {}
    except Exception as ex:
        door = {'error': str(ex)}

    # 提取关键统计与离线明细
    hc_items = []
    for k in ('core', 'switches', 'printers', 'items'):
        v = hc.get(k)
        if isinstance(v, list):
            hc_items.extend(v)
    hc_total = len(hc_items)
    hc_online = sum(1 for x in hc_items if x.get('online') or x.get('ok'))
    hc_offline = [x for x in hc_items if not (x.get('online') or x.get('ok'))]

    ap_online = ap.get('online_count', ap.get('online', len(ap.get('items', [])) if isinstance(ap.get('items'), list) else '-'))
    ap_total = ap.get('expected_total', ap.get('total', 61))
    mbps = spd.get('mbps', spd.get('download_mbps', '-'))
    pub_ip = spd.get('public_ip', spd.get('ip', '-'))

    door_online = door.get('online', '-')
    door_total = door.get('total', '-')
    door_items = door.get('items') or []
    door_offline = [x for x in door_items if not x.get('online')]

    has_alert = (len(hc_offline) > 0) or (len(door_offline) > 0)
    summary = f"网络与打印机 {hc_online}/{hc_total} 在线 · AP {ap_online}/{ap_total} · 外网 {mbps} Mbps · 门禁 {door_online}/{door_total} 在线"

    off_rows = ''
    for x in hc_offline:
        off_rows += f"<tr><td style='padding:8px;border:1px solid #e5e7eb;'>网络/打印机</td><td style='padding:8px;border:1px solid #e5e7eb;'><b>{x.get('name','-')}</b></td><td style='padding:8px;border:1px solid #e5e7eb;font-family:monospace;'>{x.get('ip') or x.get('host') or '-'}</td><td style='padding:8px;border:1px solid #e5e7eb;color:#b91c1c;'>离线</td></tr>"
    for x in door_offline:
        off_rows += f"<tr><td style='padding:8px;border:1px solid #e5e7eb;'>门禁设备</td><td style='padding:8px;border:1px solid #e5e7eb;'><b>{x.get('name','-')}</b></td><td style='padding:8px;border:1px solid #e5e7eb;font-family:monospace;'>{x.get('uid','-')}</td><td style='padding:8px;border:1px solid #e5e7eb;color:#b91c1c;'>离线</td></tr>"

    alert_block = (
        f"<h3 style='margin:18px 0 8px;color:#b91c1c;'>⚠️ 发现离线异常设备（共 {len(hc_offline)+len(door_offline)} 台）</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:13px;'><thead><tr style='background:#fef2f2;'><th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>类型</th><th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>设备名称</th><th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>IP / UID</th><th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>状态</th></tr></thead><tbody>" + off_rows + "</tbody></table>"
    ) if has_alert else "<div style='margin:16px 0;padding:12px 14px;background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;color:#166534;font-size:13.5px;'>✅ 本次巡检全部网络设备、打印机与门禁均正常在线，无异常告警。</div>"

    _v9_mail_extra = ''
    try:
        _d9 = _v9_collect_deep_all()
        _t9 = _d9.get('traffic') or {}
        if _t9.get('ok'):
            _tr_rows = ''.join([f"<tr><td style='padding:7px;border:1px solid #e5e7eb;'><b>{i['name']}</b> <span style='color:#6b7280'>({i['alias']})</span></td><td style='padding:7px;border:1px solid #e5e7eb;'>{i['in_mbps']} Mbps / {i['out_mbps']} Mbps</td><td style='padding:7px;border:1px solid #e5e7eb;'>{i['in_util']} / {i['out_util']}</td><td style='padding:7px;border:1px solid #e5e7eb;'>{i['in_total']} / {i['out_total']}</td><td style='padding:7px;border:1px solid #e5e7eb;'>{i['status']}</td></tr>" for i in _t9.get('interfaces',[])])
            _v9_mail_extra += f"<h3 style='margin:18px 0 8px;font-size:14.5px;'>接口流量占用（双 WAN 合计：入 {_t9.get('wan_in_mbps',0)} Mbps / 出 {_t9.get('wan_out_mbps',0)} Mbps）</h3><table style='width:100%;border-collapse:collapse;font-size:12.5px;'><thead><tr style='background:#f9fafb;'><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>接口</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>300s 入/出</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>利用率</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>累计收/发</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>状态</th></tr></thead><tbody>{_tr_rows}</tbody></table>"
        _ap9 = _d9.get('ap_floors') or {}
        if _ap9.get('ok') and _ap9.get('floors'):
            _fl_rows = ''.join([f"<tr><td style='padding:7px;border:1px solid #e5e7eb;'><b>{f['floor']}</b></td><td style='padding:7px;border:1px solid #e5e7eb;'>{f['ap_count']} 台（正常 {f['normal']} / 异常 {f['fault']}）</td><td style='padding:7px;border:1px solid #e5e7eb;'>{f['pct']}%</td><td style='padding:7px;border:1px solid #e5e7eb;'>{f['sta']} 台</td></tr>" for f in _ap9.get('floors',[])])
            _v9_mail_extra += f"<h3 style='margin:18px 0 8px;font-size:14.5px;'>AP 分楼层工作状态（总计 {_ap9.get('total')} 台 · 在线终端 {_ap9.get('sta_total')} 台）</h3><table style='width:100%;border-collapse:collapse;font-size:12.5px;'><thead><tr style='background:#f9fafb;'><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>楼层分组</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>AP 数量</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>占比</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>关联终端</th></tr></thead><tbody>{_fl_rows}</tbody></table>"
        _ds9 = _d9.get('dev_status') or {}
        if _ds9.get('ok'):
            _dv_rows = ''.join([f"<tr><td style='padding:7px;border:1px solid #e5e7eb;'><b>{d['name']}</b> ({d['ip']})</td><td style='padding:7px;border:1px solid #e5e7eb;'>{d['model']}</td><td style='padding:7px;border:1px solid #e5e7eb;'>{d['uptime']}</td><td style='padding:7px;border:1px solid #e5e7eb;'>{d['cpu']} / {d['memory']}</td></tr>" for d in _ds9.get('devices',[])])
            _v9_mail_extra += f"<h3 style='margin:18px 0 8px;font-size:14.5px;'>防火墙与无线 AC 运行状态</h3><table style='width:100%;border-collapse:collapse;font-size:12.5px;'><thead><tr style='background:#f9fafb;'><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>设备</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>型号</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>运行时长</th><th style='padding:7px;border:1px solid #e5e7eb;text-align:left;'>CPU / 内存</th></tr></thead><tbody>{_dv_rows}</tbody></table>"
        _n9 = _d9.get('nas') or {}
        if _n9.get('ok'):
            _nst = '在线 (' + str(_n9.get('ms')) + ' ms)' if _n9.get('online') else '离线'
            _v9_mail_extra += f"<div style='margin-top:14px;padding:10px 12px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;font-size:12.5px;'><b>NAS 运行状况：</b>{_n9.get('name')} ({_n9.get('ip')}:{_n9.get('port')}) · <b>{_nst}</b></div>"
    except Exception:
        pass
    all_rows = ''.join([
        f"<tr><td style='padding:7px 8px;border:1px solid #e5e7eb;'>{x.get('name','-')}</td><td style='padding:7px 8px;border:1px solid #e5e7eb;font-family:monospace;'>{x.get('ip') or x.get('host') or '-'}</td><td style='padding:7px 8px;border:1px solid #e5e7eb;'>{'<span style=color:#166534;font-weight:700>在线</span>' if (x.get('online') or x.get('ok')) else '<span style=color:#b91c1c;font-weight:700>离线</span>'} ({x.get('latency_ms', x.get('ms', '-'))}ms)</td></tr>"
        for x in hc_items
    ])

    html = f"""
    <div style="font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;max-width:740px;margin:0 auto;color:#111;border:1px solid #e5e7eb;border-radius:12px;overflow:hidden;">
      <div style="background:#111;color:#fff;padding:18px 22px;">
        <div style="font-size:18px;font-weight:700;">ITAdmin 企业 IT 行政管理平台 · IT 运维巡检日报</div>
        <div style="font-size:12.5px;color:#d1d5db;margin-top:4px;">触发方式：{trigger_label} ｜ 巡检时间（北京时间）：{now_str}</div>
      </div>
      <div style="padding:20px 22px;">
        <table style="width:100%;border-collapse:separate;border-spacing:8px;margin:-8px -8px 10px;">
          <tr>
            <td style="background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:12px;"><div style="font-size:12px;color:#6b7280;">网络与打印机</div><div style="font-size:20px;font-weight:700;margin-top:4px;">{hc_online} / {hc_total} 在线</div></td>
            <td style="background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:12px;"><div style="font-size:12px;color:#6b7280;">无线 AP 在线</div><div style="font-size:20px;font-weight:700;margin-top:4px;">{ap_online} / {ap_total} 台</div></td>
            <td style="background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:12px;"><div style="font-size:12px;color:#6b7280;">外网实时下行</div><div style="font-size:20px;font-weight:700;margin-top:4px;">{mbps} Mbps</div><div style="font-size:11px;color:#6b7280;">IP: {pub_ip}</div></td>
            <td style="background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:12px;"><div style="font-size:12px;color:#6b7280;">门禁设备在线</div><div style="font-size:20px;font-weight:700;margin-top:4px;">{door_online} / {door_total} 台</div></td>
          </tr>
        </table>
        {alert_block}
        <h3 style="margin:18px 0 8px;font-size:14.5px;">核心网络、交换机与打印机巡检明细</h3>
        <table style="width:100%;border-collapse:collapse;font-size:12.5px;">
          <thead><tr style="background:#f9fafb;"><th style="padding:8px;border:1px solid #e5e7eb;text-align:left;">设备名称</th><th style="padding:8px;border:1px solid #e5e7eb;text-align:left;">IP 地址</th><th style="padding:8px;border:1px solid #e5e7eb;text-align:left;">状态与延迟</th></tr></thead>
          <tbody>{all_rows}</tbody>
        </table>
        {_v9_mail_extra}
        <div style="margin-top:18px;font-size:12px;color:#9ca3af;text-align:center;">本邮件由 ITAdmin 企业 IT 行政管理平台自动发送（严格只读巡检，未变更任何设备配置）</div>
      </div>
    </div>
    """

    cfg = _s3_get_cfg()
    mail_status = '未开启邮件发送'
    should_mail = force_mail or (bool(cfg.get('send_mail')) and (not cfg.get('only_on_alert') or has_alert))
    if should_mail:
        prefix = '【发现离线异常】' if has_alert else '【全部正常】'
        subj = f"[ITAdmin巡检日报]{prefix} {now_str[:16]} · 网络{hc_online}/{hc_total} · 门禁{door_online}/{door_total}"
        ok_m, m_msg = _s3_send_html_mail(subj, html, cfg.get('to_emails', ''))
        mail_status = m_msg
    elif cfg.get('send_mail') and cfg.get('only_on_alert') and not has_alert:
        mail_status = '全部设备在线（已设仅异常发信，本次跳过）'

    conn = _s3sql.connect(_s3_db_path())
    try:
        conn.execute('UPDATE net_sched_cfg SET last_run_at=?, last_summary=?, last_mail_status=? WHERE id=1', (now_str, summary, mail_status))
        conn.commit()
    finally:
        conn.close()

    try:
        if hc: _sn6_save_key('health', hc)
        if spd: _sn6_save_key('speed', spd)
        if ap: _sn6_save_key('ap_scan', ap)
        if door: _sn6_save_key('door', door)
        if '_V9_CACHE' in globals(): _sn6_save_key('deep', {'ok': True, 'traffic': _V9_CACHE.get('traffic'), 'ap_floors': _V9_CACHE.get('ap_floors'), 'dev_status': _V9_CACHE.get('dev_status'), 'nas': _V9_CACHE.get('nas')})
    except Exception:
        pass
    if '_v8_write_audit' in globals():
        _v8_write_audit('system', trigger_label, '网络运维', trigger_label, f"{summary} ｜ 邮件：{mail_status}", '127.0.0.1', 200)
    return {'ok': True, 'run_at': now_str, 'summary': summary, 'mail_status': mail_status}

def _s3_sched_loop():
    while True:
        try:
            cfg = _s3_get_cfg()
            if cfg.get('enabled'):
                now = _s3dt.datetime.now(_S3_CN_TZ)
                wd = str(now.isoweekday())  # 1=周一 .. 7=周日
                wds = [x.strip() for x in (cfg.get('weekdays') or '').split(',') if x.strip()]
                hhmm = now.strftime('%H:%M')
                slot = now.strftime('%Y-%m-%d ') + hhmm
                if wd in wds and hhmm == (cfg.get('run_time') or '09:30') and cfg.get('last_run_slot') != slot:
                    conn = _s3sql.connect(_s3_db_path())
                    try:
                        conn.execute('UPDATE net_sched_cfg SET last_run_slot=? WHERE id=1', (slot,))
                        conn.commit()
                    finally:
                        conn.close()
                    _s3_run_inspection_and_report('定时自动巡检', force_mail=False)
        except Exception:
            pass
        _s3time.sleep(25)

try:
    _s3_init_db()
    _s3th.Thread(target=_s3_sched_loop, daemon=True).start()
except Exception as _s3e:
    print('v83 sched warn:', _s3e)

@app.get('/api/net/sched-config')
async def _s3_api_get_cfg(request: _S3Req):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    cfg = _s3_get_cfg()
    cfg['now_cn'] = _s3dt.datetime.now(_S3_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    return _S3JsonResp({'ok': True, 'cfg': cfg})

@app.post('/api/net/sched-config')
async def _s3_api_save_cfg(request: _S3Req):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    d = await request.json()
    res = _s3_save_cfg(d)
    if '_v8_write_audit' in globals() and '_v8_user_from_req' in globals():
        u, dn = _v8_user_from_req(request)
        _v8_write_audit(u, dn, '网络运维', '更新定时巡检设置', f"启用={bool(d.get('enabled'))} 星期={d.get('weekdays')} 时间={d.get('run_time')}", '', 200)
    return _S3JsonResp(res)

@app.post('/api/net/sched-run-now')
def _s3_api_run_now(request: _S3Req, to: str = ''):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    if to.strip():
        conn = _s3sql.connect(_s3_db_path())
        try:
            conn.execute('UPDATE net_sched_cfg SET to_emails=? WHERE id=1', (to.strip(),))
            conn.commit()
        finally:
            conn.close()
    res = _s3_run_inspection_and_report('手动触发巡检日报', force_mail=True)
    return _S3JsonResp(res)
# === ITAdmin_V83_SCHED_API_END ===

# === ITAdmin_V9_DEEP_API_START ===
import re as _v9re, time as _v9time, socket as _v9sock, shutil as _v9shutil, datetime as _v9dt
from concurrent.futures import ThreadPoolExecutor as _V9Pool
from fastapi import Request as _V9Req
from fastapi.responses import JSONResponse as _V9JsonResp

_V9_CN_TZ = _v9dt.timezone(_v9dt.timedelta(hours=8))
_V9_CACHE = {'traffic': None, 'ap_floors': None, 'dev_status': None, 'nas': None}
_V9_FORBIDDEN = ('system-view', 'sys ', 'save', 'undo', 'reset', 'reboot', 'delete', 'format', 'screen-length', 'shutdown')

def _v9_ssh_readonly(host, username, password, commands, port=22, timeout=10):
    try:
        import paramiko
    except Exception:
        return None, '容器内尚未安装 paramiko，请在 Docker 终端执行 pip install paramiko'
    for cmd in commands:
        cl = cmd.strip().lower()
        if not cl.startswith('display ') or any(bad in cl for bad in _V9_FORBIDDEN):
            return None, f'安全拦截：拒绝执行非只读命令 {cmd}'
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    outputs = {}
    try:
        client.connect(host, port=port, username=username, password=password, timeout=timeout, allow_agent=False, look_for_keys=False)
        chan = client.invoke_shell(width=240, height=60)
        chan.settimeout(2.5)
        def _drain(wait_s=0.6):
            buf = b''
            t0 = _v9time.time()
            while _v9time.time() - t0 < wait_s:
                if chan.recv_ready():
                    buf += chan.recv(65535)
                    t0 = _v9time.time()
                else:
                    _v9time.sleep(0.06)
            return buf.decode('utf-8', errors='ignore')
        _drain(1.0)
        for cmd in commands:
            _drain(0.2)
            chan.send(cmd + '\n')
            raw = ''
            pages = 0
            t_start = _v9time.time()
            last_recv = t_start
            while _v9time.time() - t_start < 14.0:
                if chan.recv_ready():
                    chunk = chan.recv(65535).decode('utf-8', errors='ignore')
                    raw += chunk
                    last_recv = _v9time.time()
                    clean_chunk = _v9re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', chunk)
                    if 'More' in clean_chunk and ('----' in clean_chunk or '--' in clean_chunk):
                        pages += 1
                        if pages > 28:
                            chan.send('q')
                            _drain(0.3)
                            break
                        chan.send(' ')
                        continue
                else:
                    _v9time.sleep(0.08)
                    clean_raw = _v9re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', raw)
                    lines = [ln.strip() for ln in clean_raw.splitlines() if ln.strip()]
                    if lines and _v9re.search(r'<[^>]+>\s*$', lines[-1]) and (_v9time.time() - last_recv) > 0.28:
                        break
                    if (_v9time.time() - last_recv) > 2.2 and len(raw) > 20:
                        break
            raw = _v9re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', raw)
            raw = _v9re.sub(r'-+\s*More\s*-+', '', raw)
            outputs[cmd] = raw
        chan.close()
        client.close()
        return outputs, None
    except Exception as ex:
        try:
            client.close()
        except Exception:
            pass
        return None, str(ex)
def _v9_fmt_bytes(b):
    if b is None:
        return '-'
    b = float(b)
    if b >= 1099511627776:
        return f'{b/1099511627776:.2f} TB'
    if b >= 1073741824:
        return f'{b/1073741824:.2f} GB'
    if b >= 1048576:
        return f'{b/1048576:.1f} MB'
    return f'{b:.0f} B'

def _v9_parse_intf(raw, name, alias):
    if not raw or 'Unrecognized command' in raw or 'Wrong parameter' in raw:
        return {'name': name, 'alias': alias, 'status': '未知', 'in_mbps': 0.0, 'out_mbps': 0.0, 'in_util': '-', 'out_util': '-', 'in_peak': '-', 'out_peak': '-', 'in_total': '-', 'out_total': '-', 'errors': 0}
    m_st = _v9re.search(r'current\s+state\s*:\s*(UP|DOWN|Administratively\s+DOWN)', raw, _v9re.I)
    st = m_st.group(1).upper() if m_st else '未知'
    m_in = _v9re.search(r'Last\s+\d+\s+seconds\s+input\s+rate\s*:?\s*([\d.]+)\s*(bits/sec|bytes/sec)', raw, _v9re.I)
    m_out = _v9re.search(r'Last\s+\d+\s+seconds\s+output\s+rate\s*:?\s*([\d.]+)\s*(bits/sec|bytes/sec)', raw, _v9re.I)
    def _to_mbps(m):
        if not m: return 0.0
        v = float(m.group(1))
        return round((v * 8.0 if 'byte' in m.group(2).lower() else v) / 1e6, 2)
    m_iu = _v9re.search(r'Input\s+bandwidth\s+utilization\s*:\s*([\d.]+)%', raw, _v9re.I)
    m_ou = _v9re.search(r'Output\s+bandwidth\s+utilization\s*:\s*([\d.]+)%', raw, _v9re.I)
    m_ip = _v9re.search(r'Input\s+peak\s+rate\s*:?\s*([\d.]+)\s*(bits/sec|bytes/sec)', raw, _v9re.I)
    m_op = _v9re.search(r'Output\s+peak\s+rate\s*:?\s*([\d.]+)\s*(bits/sec|bytes/sec)', raw, _v9re.I)
    m_ib = _v9re.search(r'Input:\s*(?:\d+\s+packets,\s*)?(\d+)\s+bytes', raw, _v9re.I)
    m_ob = _v9re.search(r'Output:\s*(?:\d+\s+packets,\s*)?(\d+)\s+bytes', raw, _v9re.I)
    m_err = _v9re.search(r'Total\s+Error\s*:\s*(\d+)', raw, _v9re.I)
    return {
        'name': name, 'alias': alias, 'status': st,
        'in_mbps': _to_mbps(m_in), 'out_mbps': _to_mbps(m_out),
        'in_util': (m_iu.group(1) + '%') if m_iu else '-',
        'out_util': (m_ou.group(1) + '%') if m_ou else '-',
        'in_peak': f'{_to_mbps(m_ip):.2f} Mbps' if m_ip else '-',
        'out_peak': f'{_to_mbps(m_op):.2f} Mbps' if m_op else '-',
        'in_total': _v9_fmt_bytes(m_ib.group(1)) if m_ib else '-',
        'out_total': _v9_fmt_bytes(m_ob.group(1)) if m_ob else '-',
        'errors': int(m_err.group(1)) if m_err else 0
    }

def _v9_parse_dev_status(name, ip, ver_raw, cpu_raw, mem_raw, clk_raw):
    model = '-'
    m_mod = _v9re.search(r'(USG\d+[A-Za-z0-9-]*|AC\d+[A-Za-z0-9-]*|S\d+[A-Za-z0-9-]*)', ver_raw)
    if m_mod:
        model = 'HUAWEI ' + m_mod.group(1).strip()
    else:
        m2 = _v9re.search(r'(?:HUAWEI|Huawei)\s+([A-Za-z0-9_-]+(?:\s+[A-Za-z0-9_-]+)?)', ver_raw)
        if m2: model = m2.group(0).strip()
    ver = '-'
    m_v = _v9re.search(r'(?:VRP|Version)[^\r\n]*?(\d+\.\d+[^\r\n]*)', ver_raw)
    if m_v:
        ver = m_v.group(1).strip()[:52]
    uptime = '-'
    m_up = _v9re.search(r'uptime is\s+([^\r\n]+)', ver_raw, _v9re.I)
    if m_up:
        uptime = m_up.group(1).strip()
    # 精准提取当前 CPU（排除 Max 历史峰值）
    cpu = '-'
    for pat in [
        r'System\s+CPU\s+Using\s+Percentage\s*:\s*([\d.]+)%',
        r'CPU\s+utilization\s+for\s+five\s+seconds\s*:\s*([\d.]+)%',
        r'Current\s+CPU\s+Usage\s*:\s*([\d.]+)%',
        r'Control\s+Plane.*?CPU\s+Usage\s*:\s*([\d.]+)%',
        r'System\s+cpu\s+use\s+rate\s+is\s*:\s*([\d.]+)%',
        r'CPU\s+Usage\s*:\s*([\d.]+)%\s+Max',
        r'(?<!Max\s)CPU\s+Usage\s*:\s*([\d.]+)%',
        r'CPU\s+utilization\s+for\s+five\s+seconds\s*:\s*([\d.]+)%'
    ]:
        mc = _v9re.search(pat, cpu_raw, _v9re.I)
        if mc:
            cpu = mc.group(1) + '%'
            break
    dp_cpu = ''
    m_dp = _v9re.search(r'Data\s*plane\s+CPU\s+Using\s+Percentage\s*:\s*([\d.]+)%', cpu_raw, _v9re.I)
    if m_dp:
        dp_cpu = m_dp.group(1) + '%'
    mem = 'N/A'
    m_mem = _v9re.search(r'Memory\s+Using\s+Percentage(?:\s+Is)?\s*:\s*([\d.]+)%', mem_raw, _v9re.I) or _v9re.search(r'Memory\s+utilization.*?:\s*([\d.]+)%', mem_raw, _v9re.I)
    if m_mem:
        mem = m_mem.group(1) + '%'
    dev_time, drift = '-', '-'
    m_clk = _v9re.search(r'(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})', clk_raw)
    if m_clk:
        dev_time = f'{m_clk.group(1)} {m_clk.group(2)}'
        try:
            dt_dev = _v9dt.datetime.strptime(dev_time, '%Y-%m-%d %H:%M:%S').replace(tzinfo=_V9_CN_TZ)
            diff_m = int(round((dt_dev - _v9dt.datetime.now(_V9_CN_TZ)).total_seconds() / 60.0))
            drift = f'{diff_m:+d} min'
        except Exception:
            pass
    return {'name': name, 'ip': ip, 'model': model, 'version': ver, 'uptime': uptime, 'cpu': cpu, 'dp_cpu': dp_cpu, 'memory': mem, 'dev_time': dev_time, 'drift': drift}

def _v9_floor_bucket(text):
    t = (text or '').upper()
    if 'B1' in t or 'B2' in t: return 'B1&B2'
    if '1F' in t or '2F' in t: return '1F&2F'
    if '3F' in t: return '3F'
    if '4F' in t: return '4F'
    if '5F' in t: return '5F'
    return '其他'

def _v9_collect_fw():
    cmds = [
        'display interface brief',
        'display interface Eth-Trunk0',
        'display interface GE0/0/8',
        'display interface GE0/0/9',
        'display version',
        'display cpu-usage',
        'display memory-usage',
        'display clock'
    ]
    out, err = _v9_ssh_readonly(os.environ.get('FW_SSH_HOST','10.0.100.1'), os.environ.get('FW_SSH_USER','admin'), os.environ.get('FW_SSH_PASS',''), cmds)
    if err:
        return {'ok': False, 'error': err}
    brief_raw = out.get('display interface brief', '')
    brief_map = {}
    for ln in brief_raw.splitlines():
        m = _v9re.match(r'^\s*(Eth-Trunk0|(?:GigabitEthernet|GE)0/0/[89])\s+(up|down|\*down)\s+(up|down)\s+([\d.]+%)\s+([\d.]+%)', ln, _v9re.I)
        if m:
            key = m.group(1).replace('GigabitEthernet', 'GE')
            brief_map[key] = {'status': 'UP' if m.group(2).lower() == 'up' else 'DOWN', 'in_util': m.group(4), 'out_util': m.group(5)}

    def _merge_brief(parsed, key):
        b = brief_map.get(key)
        if b:
            if parsed['status'] in ('未知', 'DOWN') and b['status'] == 'UP':
                parsed['status'] = 'UP'
            if parsed['in_util'] == '-':
                parsed['in_util'] = b['in_util']
            if parsed['out_util'] == '-':
                parsed['out_util'] = b['out_util']
        return parsed

    intfs = [
        _merge_brief(_v9_parse_intf(out.get('display interface Eth-Trunk0', ''), 'Eth-Trunk0', '内网核心上联'), 'Eth-Trunk0'),
        _merge_brief(_v9_parse_intf(out.get('display interface GE0/0/8', ''), 'GE0/0/8', '联通 WAN'), 'GE0/0/8'),
        _merge_brief(_v9_parse_intf(out.get('display interface GE0/0/9', ''), 'GE0/0/9', '电信 WAN'), 'GE0/0/9'),
    ]
    wan_in = round(intfs[1]['in_mbps'] + intfs[2]['in_mbps'], 2)
    wan_out = round(intfs[1]['out_mbps'] + intfs[2]['out_mbps'], 2)
    dev = _v9_parse_dev_status(
        '防火墙', '10.0.100.1',
        out.get('display version', ''), out.get('display cpu-usage', ''),
        (out.get('display memory', '') or out.get('display memory-usage', '')), out.get('display clock', '')
    )
    now_s = _v9dt.datetime.now(_V9_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    traffic = {'ok': True, 'checked_at': now_s, 'interfaces': intfs, 'wan_in_mbps': wan_in, 'wan_out_mbps': wan_out}
    _V9_CACHE['traffic'] = traffic
    return {'ok': True, 'traffic': traffic, 'device': dev}
def _v9_collect_ac():
    cmds = [
        'display ap all',
        'display station all',
        'display version',
        'display cpu-usage',
        'display memory-usage',
        'display clock'
    ]
    out, err = _v9_ssh_readonly(os.environ.get('AC_SSH_HOST','10.0.120.100'), os.environ.get('AC_SSH_USER','admin'), os.environ.get('AC_SSH_PASS',''), cmds)
    if err:
        return {'ok': False, 'error': err}
    ap_raw = out.get('display ap all', '')
    sta_raw = out.get('display station all', '')

    # 解析每台 AP 行
    floor_stats = {}
    order = ['1F&2F', '3F', '4F', '5F', 'B1&B2', '其他']
    for k in order:
        floor_stats[k] = {'floor': k, 'ap_count': 0, 'normal': 0, 'fault': 0, 'sta': 0}

    total_ap, nor_ap, fault_ap, poe_low = 0, 0, 0, 0
    for ln in ap_raw.splitlines():
        s = ln.strip()
        if not s or s.startswith('-') or s.startswith('ID') or s.startswith('Total') or s.startswith('Info'):
            continue
        # 华为 AC display ap all 典型行：ID MAC Name Group IP Type State STA Uptime ...
        m_mac = _v9re.search(r'[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}', s)
        if not m_mac:
            continue
        parts = s.split()
        if len(parts) < 7:
            continue
        total_ap += 1
        ap_name = parts[2] if len(parts) > 2 else ''
        ap_grp = parts[3] if len(parts) > 3 else ''
        fl = _v9_floor_bucket(ap_name + ' ' + ap_grp)
        floor_stats[fl]['ap_count'] += 1
        if '(P)' in s:
            poe_low += 1
        # 查找状态列（nor / fault / idle / commit 等）
        st_idx = -1
        for idx_p, tok in enumerate(parts):
            if tok.lower() in ('nor', 'fault', 'idle', 'commit', 'ver-mis', 'standby', 'download'):
                st_idx = idx_p
                break
        if st_idx >= 0:
            if parts[st_idx].lower() == 'nor':
                nor_ap += 1
                floor_stats[fl]['normal'] += 1
            else:
                fault_ap += 1
                floor_stats[fl]['fault'] += 1
            if st_idx + 1 < len(parts) and parts[st_idx + 1].isdigit():
                floor_stats[fl]['sta'] += int(parts[st_idx + 1])

    m_tot = _v9re.search(r'Total\s*:\s*(\d+)', ap_raw, _v9re.I)
    if m_tot and total_ap == 0:
        total_ap = int(m_tot.group(1))
    m_nor = _v9re.search(r'nor\s*:\s*(\d+)', ap_raw, _v9re.I)
    if m_nor and nor_ap == 0:
        nor_ap = int(m_nor.group(1))
    m_flt = _v9re.search(r'fault\s*:\s*(\d+)', ap_raw, _v9re.I)
    if m_flt and fault_ap == 0:
        fault_ap = int(m_flt.group(1))

    # 解析终端数与平均信号 RSSI
    rssis = [int(x) for x in _v9re.findall(r'\s(-\d{2})\s', sta_raw) if -95 <= int(x) <= -20]
    m_sta_tot = _v9re.search(r'Total\s*:\s*(\d+)', sta_raw, _v9re.I)
    sta_total = int(m_sta_tot.group(1)) if m_sta_tot else sum(x['sta'] for x in floor_stats.values())
    avg_rssi = round(sum(rssis) / len(rssis), 1) if rssis else None
    weak_sta = sum(1 for r in rssis if r < -70)

    floors = [floor_stats[k] for k in order if floor_stats[k]['ap_count'] > 0]
    denom = max(total_ap, 1)
    for f in floors:
        f['pct'] = round(f['ap_count'] * 100.0 / denom, 1)

    dev = _v9_parse_dev_status(
        '无线 AC', '10.0.120.100',
        out.get('display version', ''), out.get('display cpu-usage', ''),
        (out.get('display memory', '') or out.get('display memory-usage', '')), out.get('display clock', '')
    )
    now_s = _v9dt.datetime.now(_V9_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    ap_info = {
        'ok': True, 'checked_at': now_s,
        'total': total_ap, 'normal': nor_ap, 'fault': fault_ap, 'poe_low': poe_low,
        'sta_total': sta_total, 'avg_rssi': avg_rssi, 'weak_sta': weak_sta,
        'floors': floors
    }
    _V9_CACHE['ap_floors'] = ap_info
    return {'ok': True, 'ap_floors': ap_info, 'device': dev}

def _v9_check_nas():
    now_s = _v9dt.datetime.now(_V9_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    ip, port = '10.0.16.100', 9443
    online, ms, err = False, None, ''
    t0 = _v9time.time()
    try:
        s = _v9sock.create_connection((ip, port), timeout=3.0)
        s.close()
        online = True
        ms = round((_v9time.time() - t0) * 1000, 1)
    except Exception as ex:
        err = str(ex)
    disk = {}
    try:
        du = _v9shutil.disk_usage('/app/data')
        disk = {
            'total_tb': round(du.total / 1099511627776, 2),
            'used_gb': round(du.used / 1073741824, 2),
            'free_tb': round(du.free / 1099511627776, 2),
            'pct': round(du.used * 100.0 / max(du.total, 1), 2)
        }
    except Exception:
        pass
    res = {
        'ok': True, 'checked_at': now_s,
        'name': 'UGOS Pro NAS (DXP4800)', 'sn': 'SN-NAS-EXAMPLE-001',
        'ip': ip, 'port': port, 'online': online, 'ms': ms, 'error': err, 'disk': disk
    }
    _V9_CACHE['nas'] = res
    return res

def _v9_collect_deep_all():
    with _V9Pool(max_workers=3) as ex:
        f_fw = ex.submit(_v9_collect_fw)
        f_ac = ex.submit(_v9_collect_ac)
        f_nas = ex.submit(_v9_check_nas)
        fw_res = f_fw.result()
        ac_res = f_ac.result()
        nas_res = f_nas.result()
    devs = []
    if fw_res.get('ok') and fw_res.get('device'):
        devs.append(fw_res['device'])
    if ac_res.get('ok') and ac_res.get('device'):
        devs.append(ac_res['device'])
    dev_status = {'ok': len(devs) > 0, 'checked_at': _v9dt.datetime.now(_V9_CN_TZ).strftime('%Y-%m-%d %H:%M:%S'), 'devices': devs, 'errors': [x.get('error') for x in (fw_res, ac_res) if not x.get('ok')]}
    _V9_CACHE['dev_status'] = dev_status
    return {
        'ok': True,
        'traffic': fw_res.get('traffic') or {'ok': False, 'error': fw_res.get('error', '未获取到数据')},
        'ap_floors': ac_res.get('ap_floors') or {'ok': False, 'error': ac_res.get('error', '未获取到数据')},
        'dev_status': dev_status,
        'nas': nas_res
    }

@app.get('/api/net/deep-inspect')
def _v9_api_deep_all(request: _V9Req):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    return _V9JsonResp(_v9_collect_deep_all())

@app.get('/api/net/nas-status')
def _v9_api_nas(request: _V9Req):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    return _V9JsonResp(_v9_check_nas())

@app.get('/api/net/deep-cache')
def _v9_api_deep_cache(request: _V9Req):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    return _V9JsonResp({'ok': True, 'cache': _V9_CACHE})
# === ITAdmin_V9_DEEP_API_END ===

# === ITAdmin_V10_CON_API_START ===
import io as _c10io, sqlite3 as _c10sql, datetime as _c10dt
from urllib.parse import quote as _c10quote
from fastapi import Request as _C10Req
from fastapi.responses import JSONResponse as _C10JsonResp, StreamingResponse as _C10StrmResp

_C10_CN_TZ = _c10dt.timezone(_c10dt.timedelta(hours=8))

def _c10_db_path():
    p = globals().get('DB_PATH')
    return str(p) if p else '/app/data/assets.db'

def _c10_init_db():
    conn = _c10sql.connect(_c10_db_path())
    try:
        conn.execute('''CREATE TABLE IF NOT EXISTS consumables (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL DEFAULT 'IT耗材',
            name TEXT NOT NULL,
            category TEXT DEFAULT '',
            spec TEXT DEFAULT '',
            unit TEXT DEFAULT '个',
            stock INTEGER DEFAULT 0,
            min_stock INTEGER DEFAULT 5,
            price REAL DEFAULT 0,
            location TEXT DEFAULT '',
            supplier TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            updated_at TEXT DEFAULT ''
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS consumable_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            consumable_id INTEGER NOT NULL,
            item_name TEXT DEFAULT '',
            domain TEXT DEFAULT '',
            op_type TEXT NOT NULL,
            delta INTEGER NOT NULL,
            before_stock INTEGER NOT NULL,
            after_stock INTEGER NOT NULL,
            person TEXT DEFAULT '',
            department TEXT DEFAULT '',
            operator TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            created_at TEXT DEFAULT ''
        )''')
        conn.commit()
    finally:
        conn.close()

try:
    _c10_init_db()
except Exception as _c10e:
    print('v10 con init warn:', _c10e)

def _c10_user(request: _C10Req):
    if '_v8_user_from_req' in globals():
        return _v8_user_from_req(request)
    try:
        fn = globals().get('require_user')
        u = fn(request) if fn else None
        if isinstance(u, dict):
            return u.get('username', ''), u.get('display_name', '') or u.get('username', '')
    except Exception:
        pass
    return '', ''

@app.get('/api/consumables')
def _c10_list(request: _C10Req, domain: str = '', kw: str = '', low_only: int = 0):
    uname, _ = _c10_user(request)
    if not uname:
        return _C10JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    _c10_init_db()
    conn = _c10sql.connect(_c10_db_path())
    conn.row_factory = _c10sql.Row
    try:
        all_rows = [dict(r) for r in conn.execute('SELECT * FROM consumables ORDER BY domain ASC, CASE WHEN stock <= min_stock THEN 0 ELSE 1 END, id DESC').fetchall()]
        summary = {
            'all_cnt': len(all_rows),
            'it_cnt': sum(1 for x in all_rows if x['domain'] == 'IT耗材'),
            'adm_cnt': sum(1 for x in all_rows if x['domain'] == '行政耗材'),
            'low_cnt': sum(1 for x in all_rows if int(x['stock'] or 0) <= int(x['min_stock'] or 0)),
            'it_low': sum(1 for x in all_rows if x['domain'] == 'IT耗材' and int(x['stock'] or 0) <= int(x['min_stock'] or 0)),
            'adm_low': sum(1 for x in all_rows if x['domain'] == '行政耗材' and int(x['stock'] or 0) <= int(x['min_stock'] or 0)),
            'total_stock': sum(int(x['stock'] or 0) for x in all_rows),
            'total_value': round(sum(int(x['stock'] or 0) * float(x['price'] or 0) for x in all_rows), 2)
        }
        items = all_rows
        if domain in ('IT耗材', '行政耗材'):
            items = [x for x in items if x['domain'] == domain]
        if int(low_only or 0):
            items = [x for x in items if int(x['stock'] or 0) <= int(x['min_stock'] or 0)]
        k = (kw or '').strip().lower()
        if k:
            items = [x for x in items if k in (x['name'] + ' ' + x['category'] + ' ' + x['spec'] + ' ' + x['location'] + ' ' + x['notes']).lower()]
        return _C10JsonResp({'ok': True, 'items': items, 'summary': summary})
    finally:
        conn.close()

@app.post('/api/consumables/save')
async def _c10_save(request: _C10Req):
    uname, dname = _c10_user(request)
    if not uname:
        return _C10JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    _c10_init_db()
    d = await request.json()
    name = str(d.get('name') or '').strip()
    if not name:
        return _C10JsonResp({'ok': False, 'error': '耗材名称不能为空'})
    domain = '行政耗材' if d.get('domain') == '行政耗材' else 'IT耗材'
    category = str(d.get('category') or '').strip()
    spec = str(d.get('spec') or '').strip()
    unit = str(d.get('unit') or '个').strip() or '个'
    stock = max(0, int(d.get('stock') or 0))
    min_stock = max(0, int(d.get('min_stock') or 0))
    price = float(d.get('price') or 0)
    location = str(d.get('location') or '').strip()
    supplier = str(d.get('supplier') or '').strip()
    notes = str(d.get('notes') or '').strip()
    now_s = _c10dt.datetime.now(_C10_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    cid = d.get('id')
    conn = _c10sql.connect(_c10_db_path())
    try:
        if cid:
            conn.execute(
                'UPDATE consumables SET domain=?, name=?, category=?, spec=?, unit=?, stock=?, min_stock=?, price=?, location=?, supplier=?, notes=?, updated_at=? WHERE id=?',
                (domain, name, category, spec, unit, stock, min_stock, price, location, supplier, notes, now_s, int(cid))
            )
            act = f'编辑{domain}'
        else:
            cur = conn.execute(
                'INSERT INTO consumables (domain, name, category, spec, unit, stock, min_stock, price, location, supplier, notes, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                (domain, name, category, spec, unit, stock, min_stock, price, location, supplier, notes, now_s)
            )
            cid = cur.lastrowid
            if stock > 0:
                conn.execute(
                    'INSERT INTO consumable_logs (consumable_id, item_name, domain, op_type, delta, before_stock, after_stock, person, department, operator, notes, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                    (cid, name, domain, '期初入库', stock, 0, stock, dname, '', dname, '新建耗材初始库存', now_s)
                )
            act = f'新增{domain}'
        conn.commit()
    finally:
        conn.close()
    if '_v8_write_audit' in globals():
        _v8_write_audit(uname, dname, '资产管理', act, f'{name}（规格:{spec or "-"}，当前库存:{stock}{unit}）', '', 200)
    return _C10JsonResp({'ok': True, 'id': cid})

@app.post('/api/consumables/adjust')
async def _c10_adjust(request: _C10Req):
    uname, dname = _c10_user(request)
    if not uname:
        return _C10JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    _c10_init_db()
    d = await request.json()
    cid = int(d.get('id') or 0)
    op_type = str(d.get('op_type') or '领用出库')
    qty = abs(int(d.get('qty') or 0))
    if not cid or qty <= 0:
        return _C10JsonResp({'ok': False, 'error': '请输入大于 0 的数量'})
    person = str(d.get('person') or '').strip()
    dept = str(d.get('department') or '').strip()
    notes = str(d.get('notes') or '').strip()
    now_s = _c10dt.datetime.now(_C10_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    conn = _c10sql.connect(_c10_db_path())
    conn.row_factory = _c10sql.Row
    try:
        row = conn.execute('SELECT * FROM consumables WHERE id=?', (cid,)).fetchone()
        if not row:
            return _C10JsonResp({'ok': False, 'error': '耗材不存在'})
        before = int(row['stock'] or 0)
        delta = qty if op_type == '入库' else -qty
        after = before + delta
        if after < 0:
            return _C10JsonResp({'ok': False, 'error': f'库存不足！当前仅剩 {before} {row["unit"]}'})
        conn.execute('UPDATE consumables SET stock=?, updated_at=? WHERE id=?', (after, now_s, cid))
        conn.execute(
            'INSERT INTO consumable_logs (consumable_id, item_name, domain, op_type, delta, before_stock, after_stock, person, department, operator, notes, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
            (cid, row['name'], row['domain'], op_type, delta, before, after, person, dept, dname, notes, now_s)
        )
        conn.commit()
        item_name, dom, unit = row['name'], row['domain'], row['unit']
    finally:
        conn.close()
    if '_v8_write_audit' in globals():
        _v8_write_audit(uname, dname, '资产管理', f'{dom}{op_type}', f'{item_name} {delta:+d}{unit}（{before}→{after}） 领用/经手:{person or "-"} {dept}', '', 200)
    return _C10JsonResp({'ok': True, 'after_stock': after})

@app.post('/api/consumables/delete')
async def _c10_delete(request: _C10Req):
    uname, dname = _c10_user(request)
    if not uname:
        return _C10JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    cid = int((await request.json()).get('id') or 0)
    conn = _c10sql.connect(_c10_db_path())
    conn.row_factory = _c10sql.Row
    try:
        r = conn.execute('SELECT name, domain FROM consumables WHERE id=?', (cid,)).fetchone()
        conn.execute('DELETE FROM consumables WHERE id=?', (cid,))
        conn.commit()
    finally:
        conn.close()
    if r and '_v8_write_audit' in globals():
        _v8_write_audit(uname, dname, '资产管理', f'删除{r["domain"]}', r['name'], '', 200)
    return _C10JsonResp({'ok': True})

@app.get('/api/consumables/logs')
def _c10_logs(request: _C10Req, domain: str = '', kw: str = ''):
    uname, _ = _c10_user(request)
    if not uname:
        return _C10JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    _c10_init_db()
    conn = _c10sql.connect(_c10_db_path())
    conn.row_factory = _c10sql.Row
    try:
        where, params = ['1=1'], []
        if domain in ('IT耗材', '行政耗材'):
            where.append('domain=?'); params.append(domain)
        if (kw or '').strip():
            like = '%' + kw.strip() + '%'
            where.append('(item_name LIKE ? OR person LIKE ? OR department LIKE ? OR notes LIKE ?)')
            params.extend([like, like, like, like])
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM consumable_logs WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT 500", params).fetchall()]
        return _C10JsonResp({'ok': True, 'items': rows})
    finally:
        conn.close()

@app.get('/api/consumables/export')
def _c10_export(request: _C10Req):
    import openpyxl as _oxl
    from openpyxl.styles import Font as _OFont, PatternFill as _OFill
    uname, dname = _c10_user(request)
    if not uname:
        return _C10JsonResp({'ok': False, 'error': '未登录'}, status_code=401)
    _c10_init_db()
    conn = _c10sql.connect(_c10_db_path())
    conn.row_factory = _c10sql.Row
    try:
        rows = [dict(r) for r in conn.execute('SELECT * FROM consumables ORDER BY domain ASC, id ASC').fetchall()]
        logs = [dict(r) for r in conn.execute('SELECT * FROM consumable_logs ORDER BY id DESC LIMIT 500').fetchall()]
    finally:
        conn.close()
    wb = _oxl.Workbook()
    hfill = _OFill('solid', fgColor='111111')
    hfont = _OFont(color='FFFFFF', bold=True)
    for idx, dom in enumerate(['IT耗材', '行政耗材']):
        ws = wb.active if idx == 0 else wb.create_sheet(dom)
        ws.title = dom
        ws.append(['名称','分类','规格型号','单位','当前库存','预警阈值','参考单价(元)','库存总值(元)','存放位置','供应商','备注','更新时间'])
        for c in ws[1]: c.fill = hfill; c.font = hfont
        for r in rows:
            if r['domain'] != dom: continue
            val = round(int(r['stock'] or 0) * float(r['price'] or 0), 2)
            ws.append([r['name'], r['category'], r['spec'], r['unit'], r['stock'], r['min_stock'], r['price'], val, r['location'], r['supplier'], r['notes'], r['updated_at']])
    ws3 = wb.create_sheet('出入库流水')
    ws3.append(['时间','类型','耗材名称','操作','变动数量','变动前','变动后','领用/经手人','部门','操作账号','备注'])
    for c in ws3[1]: c.fill = hfill; c.font = hfont
    for l in logs:
        ws3.append([l['created_at'], l['domain'], l['item_name'], l['op_type'], l['delta'], l['before_stock'], l['after_stock'], l['person'], l['department'], l['operator'], l['notes']])
    buf = _c10io.BytesIO()
    wb.save(buf)
    data = buf.getvalue()
    fn = f"ITAdmin_耗材库存台账_{_c10dt.datetime.now(_C10_CN_TZ).strftime('%Y-%m-%d')}.xlsx"
    if '_v8_write_audit' in globals():
        _v8_write_audit(uname, dname, '资产管理', '导出耗材库存 Excel', fn, '', 200)
    return _C10StrmResp(iter([data]), media_type='application/octet-stream', headers={
        'Content-Disposition': "attachment; filename*=UTF-8''" + _c10quote(fn),
        'Content-Length': str(len(data)),
        'X-Accel-Buffering': 'no'
    })
# === ITAdmin_V10_CON_API_END ===

# === ITAdmin_V106_SNAP_API_START ===
import sqlite3 as _sn6sql, json as _sn6json, datetime as _sn6dt
from fastapi import Request as _Sn6Req
from fastapi.responses import JSONResponse as _Sn6JsonResp

_SN6_CN_TZ = _sn6dt.timezone(_sn6dt.timedelta(hours=8))

def _sn6_db_path():
    p = globals().get('DB_PATH')
    return str(p) if p else '/app/data/assets.db'

def _sn6_init():
    conn = _sn6sql.connect(_sn6_db_path())
    try:
        conn.execute('''CREATE TABLE IF NOT EXISTS net_inspect_snapshot (
            k TEXT PRIMARY KEY,
            val TEXT NOT NULL,
            updated_at TEXT DEFAULT ''
        )''')
        conn.commit()
    finally:
        conn.close()

def _sn6_save_key(k, obj):
    try:
        _sn6_init()
        now_s = _sn6dt.datetime.now(_SN6_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
        conn = _sn6sql.connect(_sn6_db_path())
        try:
            conn.execute('INSERT OR REPLACE INTO net_inspect_snapshot (k, val, updated_at) VALUES (?,?,?)', (k, _sn6json.dumps(obj, ensure_ascii=False), now_s))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass

def _sn6_load_all():
    _sn6_init()
    conn = _sn6sql.connect(_sn6_db_path())
    conn.row_factory = _sn6sql.Row
    try:
        res = {}
        latest = ''
        for r in conn.execute('SELECT k, val, updated_at FROM net_inspect_snapshot').fetchall():
            try:
                res[r['k']] = _sn6json.loads(r['val'])
                if (r['updated_at'] or '') > latest:
                    latest = r['updated_at']
            except Exception:
                pass
        return res, latest
    finally:
        conn.close()

try:
    _sn6_init()
    # 容器重启后自动恢复深度巡检内存缓存，总览仪表盘健康度也能立刻有数
    _sn_all, _ = _sn6_load_all()
    if _sn_all.get('deep') and '_V9_CACHE' in globals():
        _d = _sn_all['deep']
        if isinstance(_d, dict):
            for _dk in ('traffic', 'ap_floors', 'dev_status', 'nas'):
                if _d.get(_dk):
                    _V9_CACHE[_dk] = _d[_dk]
except Exception:
    pass

@app.get('/api/net/last-snapshot')
def _sn6_api_get(request: _Sn6Req):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    data, latest = _sn6_load_all()
    return _Sn6JsonResp({'ok': True, 'snapshot': data, 'updated_at': latest})

@app.post('/api/net/save-snapshot')
async def _sn6_api_save(request: _Sn6Req):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    d = await request.json()
    k = str(d.get('key') or '')
    if k in ('health', 'speed', 'ap_scan', 'door', 'deep', 'nas') and d.get('data') is not None:
        _sn6_save_key(k, d['data'])
    return _Sn6JsonResp({'ok': True})
# === ITAdmin_V106_SNAP_API_END ===

# === ITAdmin_V105_SEC_START ===
import hashlib as _shash, re as _sre, time as _stime
from fastapi import Request as _SecReq
from fastapi.responses import JSONResponse as _SecJsonResp

_SEC_UNLOCKED = {}
_SEC_VAULT = {}
_SEC_SAFE_HTML = None

def _sec_verify(request: _SecReq, admin_only=False):
    try:
        u = require_user(request)
        if not isinstance(u, dict) or not u.get('username'):
            return None, _SecJsonResp({'ok': False, 'error': '未登录或会话已过期'}, status_code=401)
        if admin_only and u.get('role') != 'admin':
            return None, _SecJsonResp({'ok': False, 'error': '需要管理员权限'}, status_code=403)
        return u, None
    except Exception:
        return None, _SecJsonResp({'ok': False, 'error': '未登录或会话已过期'}, status_code=401)

@app.middleware('http')
async def _sec_track_unlock_mw(request: _SecReq, call_next):
    resp = await call_next(request)
    if request.url.path == '/api/auth/verify-admin' and request.method == 'POST' and getattr(resp, 'status_code', 0) == 200:
        try:
            u = require_user(request)
            if isinstance(u, dict) and u.get('username'):
                _SEC_UNLOCKED[u['username']] = _stime.time() + 300
        except Exception:
            pass
    return resp

def _sec_store(val):
    tok = '__SEC_' + _shash.sha256(val.encode('utf-8')).hexdigest()[:16] + '__'
    _SEC_VAULT[tok] = val
    return tok

def _sec_build_safe_html(raw_html):
    global _SEC_SAFE_HTML
    if _SEC_SAFE_HTML is not None:
        return _SEC_SAFE_HTML
    out = raw_html
    # 1) 剥离静态 HTML 中所有敏感密码属性 data-v="..." 及 copyText('...') 里的硬编码网络/Wi-Fi密码
    secret_literals = ['CHANGE_ME_PASS', 'CHANGE_ME_WIFI', 'CHANGE_ME_GUEST', 'admin / CHANGE_ME_PASS', 'ap_admin / CHANGE_ME_PASS']
    def _repl_datav(m):
        val = m.group(1)
        if any(s in val for s in secret_literals):
            return 'data-v="' + _sec_store(val) + '"'
        return m.group(0)
    out = _sre.sub(r'data-v="([^"]+)"', _repl_datav, out)

    def _repl_copy(m):
        fn_name, val = m.group(1), m.group(2)
        if any(s in val for s in secret_literals):
            return f"{fn_name}('{_sec_store(val)}'"
        return m.group(0)
    out = _sre.sub(r"(copyTe?xt)\('([^']+)'", _repl_copy, out)
    out = _sre.sub(r"const\s+isSecret\s*=\s*\[[^\]]*CHANGE_ME[^\]]*\][^;]*;", "const isSecret = (typeof v === 'string' && v.indexOf('__SEC_') === 0);", out)
    # 2) 剥离原始网络配置文档只读存档全文，移入服务端托管
    def _repl_pre(m):
        inner = m.group(2)
        if len(inner) > 80 and ('CHANGE_ME' in inner or '10.0.' in inner):
            _SEC_VAULT['__RAW_NET_DOC__'] = inner
            return m.group(1) + '（受保护存档：点击右上角「展开 / 收起原文」并完成管理员密码验证后由服务端动态加载）' + m.group(3)
        return m.group(0)
    out = _sre.sub(r'(<pre[^>]*id="rawNetDoc"[^>]*>)([\s\S]*?)(</pre>)', _repl_pre, out)

    _SEC_SAFE_HTML = out
    return _SEC_SAFE_HTML

@app.post('/api/net/reveal-secret')
async def _sec_reveal_api(request: _SecReq):
    u, err = _sec_verify(request, admin_only=False)
    if err:
        return err
    uname = u.get('username', '')
    if _SEC_UNLOCKED.get(uname, 0) < _stime.time():
        return _SecJsonResp({'ok': False, 'error': '请先完成管理员密码二次验证'}, status_code=403)
    d = await request.json()
    tok = str(d.get('token') or '')
    if tok not in _SEC_VAULT:
        return _SecJsonResp({'ok': False, 'error': '未找到对应凭据'}, status_code=404)
    return _SecJsonResp({'ok': True, 'value': _SEC_VAULT[tok]})
# === ITAdmin_V105_SEC_END ===

# === ITAdmin_RT_MONITOR_START ===
import time as _rttime, threading as _rtth, datetime as _rtdt
from fastapi import Request as _RtReq
from fastapi.responses import JSONResponse as _RtJsonResp

_RT_CN_TZ = _rtdt.timezone(_rtdt.timedelta(hours=8))
_RT_LIGHT_INTERVAL = 120   # 2 分钟轻量巡检（网络/交换机/打印机/门禁/NAS）
_RT_AP_INTERVAL = 300      # 5 分钟 AP 深度巡检（AC650）
_RT_FAIL_THRESHOLD = 2     # 连续 2 次异常才发告警邮件
_RT_ALERT_COOLDOWN = 3600  # 同一设备 60 分钟内不重复催促告警
_RT_STATE = {
    'running': False,
    'last_light_at': '',
    'last_ap_at': '',
    'fail_cnt': {},        # key -> int
    'alerted_at': {},      # key -> float timestamp
    'alert_meta': {},      # key -> dict(type, name, target, detail)
    'last_mail_at': '',
    'last_mail_status': '',
}

def _rt_build_alert_html(now_str, new_alerts, recovered, summary_line):
    blocks = []
    if new_alerts:
        rows = ''.join([
            f"<tr><td style='padding:8px;border:1px solid #e5e7eb;'>{a['type']}</td>"
            f"<td style='padding:8px;border:1px solid #e5e7eb;'><b>{a['name']}</b></td>"
            f"<td style='padding:8px;border:1px solid #e5e7eb;font-family:monospace;'>{a['target']}</td>"
            f"<td style='padding:8px;border:1px solid #e5e7eb;color:#dc2626;font-weight:700;'>{a['detail']}</td></tr>"
            for a in new_alerts
        ])
        blocks.append(
            f"<h3 style='margin:16px 0 8px;color:#dc2626;font-size:15px;'>🚨 连续 2 次巡检异常告警（共 {len(new_alerts)} 项）</h3>"
            "<table style='width:100%;border-collapse:collapse;font-size:13px;'>"
            "<thead><tr style='background:#fef2f2;'><th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>类型</th>"
            "<th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>设备 / 项目</th>"
            "<th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>IP / 标识</th>"
            "<th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>异常说明</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    if recovered:
        rows = ''.join([
            f"<tr><td style='padding:8px;border:1px solid #e5e7eb;'>{a['type']}</td>"
            f"<td style='padding:8px;border:1px solid #e5e7eb;'><b>{a['name']}</b></td>"
            f"<td style='padding:8px;border:1px solid #e5e7eb;font-family:monospace;'>{a['target']}</td>"
            f"<td style='padding:8px;border:1px solid #e5e7eb;color:#166534;font-weight:700;'>已恢复在线</td></tr>"
            for a in recovered
        ])
        blocks.append(
            f"<h3 style='margin:16px 0 8px;color:#166534;font-size:15px;'>✅ 设备已恢复正常（共 {len(recovered)} 项）</h3>"
            "<table style='width:100%;border-collapse:collapse;font-size:13px;'>"
            "<thead><tr style='background:#f0fdf4;'><th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>类型</th>"
            "<th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>设备 / 项目</th>"
            "<th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>IP / 标识</th>"
            "<th style='padding:8px;border:1px solid #e5e7eb;text-align:left;'>状态</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    return (
        "<div style=\"font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;max-width:720px;margin:0 auto;color:#111;border:1px solid #e5e7eb;border-radius:12px;overflow:hidden;\">"
        "<div style='background:#111;color:#fff;padding:16px 20px;'>"
        "<div style='font-size:17px;font-weight:700;'>ITAdmin 办公大楼 · 实时运维监控告警</div>"
        f"<div style='font-size:12px;color:#d1d5db;margin-top:4px;'>检测时间（北京时间）：{now_str} ｜ 策略：2分钟探活 · 5分钟AP · 连续2次异常触发</div>"
        "</div>"
        "<div style='padding:18px 20px;'>"
        f"<div style='padding:10px 12px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;font-size:13px;'><b>当前全楼总览：</b>{summary_line}</div>"
        + ''.join(blocks) +
        "<div style='margin-top:18px;font-size:12px;color:#9ca3af;text-align:center;'>本邮件由 ITAdmin 企业 IT 行政管理平台实时监控模块自动发送（同一故障 60 分钟内不重复提醒）</div>"
        "</div></div>"
    )

def _rt_eval_items(checks, now_ts, new_alerts, recovered):
    fail_cnt = _RT_STATE['fail_cnt']
    alerted_at = _RT_STATE['alerted_at']
    alert_meta = _RT_STATE['alert_meta']
    for item in checks:
        k = item['key']
        if item['ok']:
            fail_cnt[k] = 0
            if k in alerted_at:
                alerted_at.pop(k, None)
                meta = alert_meta.pop(k, item)
                recovered.append(meta)
        else:
            fail_cnt[k] = fail_cnt.get(k, 0) + 1
            if fail_cnt[k] >= _RT_FAIL_THRESHOLD:
                last_t = alerted_at.get(k, 0)
                if (now_ts - last_t) >= _RT_ALERT_COOLDOWN:
                    alerted_at[k] = now_ts
                    alert_meta[k] = item
                    new_alerts.append(item)

def _rt_sync_deep_snapshot():
    if '_V9_CACHE' in globals():
        _sn6_save_key('deep', {
            'ok': True,
            'traffic': _V9_CACHE.get('traffic'),
            'ap_floors': _V9_CACHE.get('ap_floors'),
            'dev_status': _V9_CACHE.get('dev_status'),
            'nas': _V9_CACHE.get('nas')
        })

def _rt_monitor_loop():
    _RT_STATE['running'] = True
    _rttime.sleep(15)
    sys_user = {'username': 'system', 'display_name': '实时监控', 'role': 'admin'}
    last_ap_ts = 0.0
    while True:
        t_start = _rttime.time()
        try:
            now_s = _rtdt.datetime.now(_RT_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
            checks = []
            hc_on, hc_tot = 0, 0
            dr_on, dr_tot = 0, 0
            nas_txt = '待测'

            # 1) 轻量巡检：核心/交换机/打印机
            hc = {}
            try:
                fn_hc = globals().get('net_health_check') or _s3_find_route_fn('/api/net/health-check')
                if fn_hc:
                    hc = fn_hc(user=sys_user) or {}
                    if hc.get('items'):
                        _sn6_save_key('health', hc)
                        hc_tot = len(hc['items'])
                        hc_on = sum(1 for x in hc['items'] if x.get('online'))
                        for x in hc['items']:
                            host = x.get('host') or x.get('ip') or x.get('name') or ''
                            checks.append({
                                'key': f"net:{host}",
                                'type': x.get('group') or '网络/打印机',
                                'name': x.get('name') or host,
                                'target': host,
                                'ok': bool(x.get('online')),
                                'detail': '端口探活连续失败（离线）'
                            })
            except Exception:
                pass

            # 2) 轻量巡检：门禁终端
            try:
                fn_dr = globals().get('get_door_status') or _s3_find_route_fn('/api/net/door-status')
                if fn_dr:
                    dr = fn_dr(user=sys_user) or {}
                    if isinstance(dr.get('items'), list) and len(dr['items']) > 0:
                        _sn6_save_key('door', dr)
                        dr_tot = len(dr['items'])
                        dr_on = sum(1 for x in dr['items'] if x.get('online'))
                        for d in dr['items']:
                            uid = d.get('uid') or d.get('sn') or d.get('name') or ''
                            checks.append({
                                'key': f"door:{uid}",
                                'type': '门禁终端',
                                'name': d.get('name') or uid,
                                'target': d.get('sn') or uid,
                                'ok': bool(d.get('online')),
                                'detail': '门禁终端连续离线'
                            })
            except Exception:
                pass

            # 3) 轻量巡检：绿联 NAS
            try:
                nas = _v9_check_nas()
                if nas and nas.get('ok'):
                    nas_txt = '在线' if nas.get('online') else '离线'
                    checks.append({
                        'key': 'nas:10.0.16.100',
                        'type': '存储设备',
                        'name': nas.get('name') or '绿联 NAS (UGOS Pro)',
                        'target': f"{nas.get('ip','10.0.16.100')}:{nas.get('port',9443)}",
                        'ok': bool(nas.get('online')),
                        'detail': f"NAS 管理端口不可达（{nas.get('error') or '离线'}）"
                    })
            except Exception:
                pass

            _RT_STATE['last_light_at'] = now_s

            # 4) 每 5 分钟执行一次 AP 深度巡检（仅采集 AC650，不触发已关闭 SSH 的防火墙）
            if (t_start - last_ap_ts) >= _RT_AP_INTERVAL:
                try:
                    ac_res = _v9_collect_ac()
                    last_ap_ts = t_start
                    _RT_STATE['last_ap_at'] = now_s
                    if ac_res and ac_res.get('ok'):
                        if ac_res.get('device'):
                            prev_devs = [d for d in ((_V9_CACHE.get('dev_status') or {}).get('devices') or []) if d.get('ip') != ac_res['device'].get('ip')]
                            prev_devs.append(ac_res['device'])
                            _V9_CACHE['dev_status'] = {'ok': True, 'checked_at': now_s, 'devices': prev_devs}
                        ap_info = ac_res.get('ap_floors') or {}
                        if ap_info.get('ok'):
                            fault_cnt = int(ap_info.get('fault') or 0)
                            fault_fls = [f"{f['floor']}({f['fault']}台)" for f in (ap_info.get('floors') or []) if int(f.get('fault') or 0) > 0]
                            checks.append({
                                'key': 'ap:fault',
                                'type': '无线 AP',
                                'name': '全楼无线 AP 巡检',
                                'target': 'AC650-128AP (10.0.120.100)',
                                'ok': fault_cnt == 0,
                                'detail': f"发现 {fault_cnt} 台 AP 异常" + (f"（{'、'.join(fault_fls)}）" if fault_fls else '')
                            })
                except Exception:
                    pass

            _rt_sync_deep_snapshot()

            # 5) 连续 2 次异常防抖判定 + 发送告警/恢复邮件
            new_alerts, recovered = [], []
            _rt_eval_items(checks, _rttime.time(), new_alerts, recovered)
            if new_alerts or recovered:
                ap_c = (_V9_CACHE.get('ap_floors') or {}) if '_V9_CACHE' in globals() else {}
                ap_str = f"{ap_c.get('normal','-')}/{ap_c.get('total','-')} 台" if ap_c.get('ok') else '待采集'
                summary_line = f"网络&打印 {hc_on}/{hc_tot} 在线 · 门禁 {dr_on}/{dr_tot} 在线 · 无线 AP {ap_str} · NAS {nas_txt}"
                if new_alerts and recovered:
                    tag = f"【异常 {len(new_alerts)} 项 / 恢复 {len(recovered)} 项】"
                elif new_alerts:
                    tag = f"【发现 {len(new_alerts)} 项设备离线】"
                else:
                    tag = f"【{len(recovered)} 项设备已恢复】"
                subj = f"[ITAdmin实时告警]{tag} {now_s[5:16]}"
                html = _rt_build_alert_html(now_s, new_alerts, recovered, summary_line)
                to_emails = ''
                try:
                    to_emails = (_s3_get_cfg() or {}).get('to_emails', '')
                except Exception:
                    pass
                ok_m, m_msg = _s3_send_html_mail(subj, html, to_emails)
                _RT_STATE['last_mail_at'] = now_s
                _RT_STATE['last_mail_status'] = m_msg
                try:
                    _v8_write_audit('system', '实时监控', '网络运维', '实时告警邮件', f"{tag} {m_msg}", '127.0.0.1', 200 if ok_m else 500)
                except Exception:
                    pass
        except Exception:
            pass
        elapsed = _rttime.time() - t_start
        _rttime.sleep(max(10.0, _RT_LIGHT_INTERVAL - elapsed))

try:
    _rtth.Thread(target=_rt_monitor_loop, daemon=True).start()
except Exception as _rte:
    print('rt monitor init warn:', _rte)

@app.get('/api/net/rt-status')
def _rt_api_status(request: _RtReq):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    return _RtJsonResp({
        'ok': True,
        'running': _RT_STATE['running'],
        'light_interval_sec': _RT_LIGHT_INTERVAL,
        'ap_interval_sec': _RT_AP_INTERVAL,
        'fail_threshold': _RT_FAIL_THRESHOLD,
        'cooldown_sec': _RT_ALERT_COOLDOWN,
        'last_light_at': _RT_STATE['last_light_at'],
        'last_ap_at': _RT_STATE['last_ap_at'],
        'active_alerts': len(_RT_STATE['alerted_at']),
        'last_mail_at': _RT_STATE['last_mail_at'],
        'last_mail_status': _RT_STATE['last_mail_status'],
    })
# === ITAdmin_RT_MONITOR_END ===

# === ITAdmin_MAXKB_SYNC_START ===
import urllib.request as _mkbreq, urllib.error as _mkberr, json as _mkbjson, sqlite3 as _mkbsql, os as _mkbos, time as _mkbtime, datetime as _mkbdt, threading as _mkbth
from collections import defaultdict as _mkbdd
from fastapi import Request as _MkbReq
from fastapi.responses import JSONResponse as _MkbJsonResp

_MKB_BASE = _mkbos.environ.get('MAXKB_URL', '').rstrip('/')
_MKB_USER = _mkbos.environ.get('MAXKB_USER', 'admin')
_MKB_PASS = _mkbos.environ.get('MAXKB_PASS', '')
_MKB_KB_ID = _mkbos.environ.get('MAXKB_KB_ID', '')
_MKB_ADMIN_TOKEN = _mkbos.environ.get('MAXKB_ADMIN_TOKEN', '')
_MKB_DOC_NAME = 'ITAdmin_实时资产台账'
_MKB_CN_TZ = _mkbdt.timezone(_mkbdt.timedelta(hours=8))

def _mkb_build_asset_paragraphs():
    now_s = _mkbdt.datetime.now(_MKB_CN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    conn = _mkbsql.connect(DB_PATH)
    conn.row_factory = _mkbsql.Row
    try:
        assets = [dict(r) for r in conn.execute("SELECT * FROM assets ORDER BY COALESCE(asset_domain,'IT资产') ASC, category ASC, asset_code ASC, id ASC").fetchall()]
        renewals = []
        try:
            renewals = [dict(r) for r in conn.execute("SELECT * FROM renewals ORDER BY expire_date ASC, id ASC").fetchall()]
        except Exception:
            pass
        consumables = []
        try:
            consumables = [dict(r) for r in conn.execute("SELECT * FROM consumables ORDER BY domain ASC, category ASC, id ASC").fetchall()]
        except Exception:
            pass
    finally:
        conn.close()

    paras = []
    # 1. 全公司资产总览与分类/部门汇总
    tot_rows = len(assets)
    tot_qty = sum(int(a.get('quantity') or 1) for a in assets)
    tot_val = round(sum(float(a.get('price') or 0) * int(a.get('quantity') or 1) for a in assets), 2)
    dom_stat = _mkbdd(lambda: [0, 0, 0.0])
    cat_stat = _mkbdd(lambda: [0, 0, 0.0])
    dept_stat = _mkbdd(lambda: [0, 0, 0.0])
    st_stat = _mkbdd(int)
    for a in assets:
        dom = a.get('asset_domain') or 'IT资产'
        cat = a.get('category') or '未分类'
        dept = (a.get('department') or '').strip() or '未分配部门'
        st = a.get('status') or '未知'
        q = int(a.get('quantity') or 1)
        p = float(a.get('price') or 0) * q
        dom_stat[dom][0] += 1; dom_stat[dom][1] += q; dom_stat[dom][2] += p
        cat_stat[f"{dom}/{cat}"][0] += 1; cat_stat[f"{dom}/{cat}"][1] += q; cat_stat[f"{dom}/{cat}"][2] += p
        dept_stat[dept][0] += 1; dept_stat[dept][1] += q; dept_stat[dept][2] += p
        st_stat[st] += q

    ov_lines = [
        f"数据同步时间（北京时间）：{now_s}",
        f"全公司固定资产总计：{tot_rows} 条记录，设备总数量 {tot_qty} 件，采购原值合计 {tot_val:.2f} 元。",
        "按所属模块汇总：" + "；".join([f"{k} {v[0]}条/{v[1]}件（{v[2]:.2f}元）" for k, v in dom_stat.items()]),
        "按资产状态汇总：" + "；".join([f"{k} {v}件" for k, v in st_stat.items()]),
        "按资产分类汇总：",
    ] + [f"- {k}：{v[0]}条，共{v[1]}件，原值{v[2]:.2f}元" for k, v in sorted(cat_stat.items())] + [
        "按使用部门汇总：",
    ] + [f"- {k}：{v[0]}条，共{v[1]}件，原值{v[2]:.2f}元" for k, v in sorted(dept_stat.items(), key=lambda x: -x[1][1])]
    paras.append({'title': 'ITAdmin 全公司资产台账总览与分类部门汇总', 'content': '\n'.join(ov_lines)})

    # 2. 按「模块 + 分类」分组的资产明细（每 15 条一个分段，避免超长截断）
    by_cat = _mkbdd(list)
    for a in assets:
        by_cat[(a.get('asset_domain') or 'IT资产', a.get('category') or '未分类')].append(a)
    for (dom, cat), rows in by_cat.items():
        chunk_sz = 15
        total_chunks = (len(rows) + chunk_sz - 1) // chunk_sz
        for ci in range(total_chunks):
            sub = rows[ci * chunk_sz:(ci + 1) * chunk_sz]
            lines = [f"同步时间：{now_s} | 模块：{dom} | 资产分类：{cat}（本分类共 {len(rows)} 条）"]
            for a in sub:
                parts = [
                    f"编号:{a.get('asset_code') or '未编号'}",
                    f"名称:{' '.join(filter(None, [a.get('brand'), a.get('name'), a.get('model')]))}",
                    f"状态:{a.get('status') or '-'}",
                    f"使用人:{a.get('current_user') or '闲置/公用'}",
                ]
                if a.get('department'): parts.append(f"部门:{a['department']}")
                if a.get('location'): parts.append(f"位置:{a['location']}")
                if a.get('serial_number'): parts.append(f"SN:{a['serial_number']}")
                if int(a.get('quantity') or 1) > 1: parts.append(f"数量:{a['quantity']}")
                if a.get('price') is not None and str(a.get('price')) != '': parts.append(f"原值:{a['price']}元")
                if a.get('issue_date'): parts.append(f"启用:{a['issue_date']}")
                if a.get('receive_date'): parts.append(f"领用:{a['receive_date']}")
                if a.get('accessories'): parts.append(f"配件:{a['accessories']}")
                if a.get('notes'): parts.append(f"备注:{a['notes']}")
                lines.append('- ' + ' | '.join(parts))
            sfx = f"（{ci + 1}/{total_chunks}）" if total_chunks > 1 else ""
            paras.append({'title': f"资产明细：{dom} - {cat}{sfx}", 'content': '\n'.join(lines)})

    # 3. 按「使用人」汇总索引（方便快速查询某员工名下全部资产）
    by_user = _mkbdd(list)
    for a in assets:
        u = (a.get('current_user') or '').strip()
        if u:
            by_user[u].append(a)
    u_keys = sorted(by_user.keys())
    u_chunk = 20
    u_total = (len(u_keys) + u_chunk - 1) // u_chunk
    for ui in range(u_total):
        sub_u = u_keys[ui * u_chunk:(ui + 1) * u_chunk]
        lines = [f"同步时间：{now_s} | 员工名下资产归属索引"]
        for u in sub_u:
            alist = by_user[u]
            dept = next((x.get('department') for x in alist if x.get('department')), '')
            desc = '；'.join([f"{x.get('asset_code') or '未编号'} {x.get('category','')} {' '.join(filter(None,[x.get('brand'),x.get('name'),x.get('model')]))}({x.get('status','')})" for x in alist])
            lines.append(f"- {u}" + (f"（{dept}）" if dept else "") + f" 共{len(alist)}项：{desc}")
        sfx = f"（{ui + 1}/{u_total}）" if u_total > 1 else ""
        paras.append({'title': f"员工名下资产归属汇总{sfx}", 'content': '\n'.join(lines)})

    # 4. 维保与续费台账
    if renewals:
        rlines = [f"同步时间：{now_s} | 维保、专线与软件授权续费台账（共 {len(renewals)} 项）"]
        for r in renewals:
            rlines.append(
                f"- {r.get('name','-')} | 分类:{r.get('category','-')} | 供应商:{r.get('vendor','-')} | "
                f"起止:{r.get('start_date','-')}~{r.get('expire_date','-')} | 周期:{r.get('cycle','-')} | "
                f"费用:{r.get('cost') if r.get('cost') is not None else '-'}元 | 状态:{r.get('status','-')} | 备注:{r.get('notes','-')}"
            )
        paras.append({'title': '维保、专线与软件授权续费台账', 'content': '\n'.join(rlines)})

    # 5. 耗材库存台账
    if consumables:
        clines = [f"同步时间：{now_s} | IT与行政耗材库存台账（共 {len(consumables)} 种）"]
        for c_it in consumables:
            clines.append(
                f"- [{c_it.get('domain','')}] {c_it.get('name','-')}（{c_it.get('category','-')}） | 规格:{c_it.get('spec','-')} | "
                f"当前库存:{c_it.get('stock',0)}{c_it.get('unit','')} | 预警线:{c_it.get('min_stock',0)} | 参考单价:{c_it.get('unit_price',0)}元"
            )
        paras.append({'title': 'IT与行政耗材库存台账', 'content': '\n'.join(clines)})

    return paras, tot_rows

def _mkb_http(method, path, payload=None, token=None, timeout=20):
    hdrs = {'Content-Type': 'application/json'}
    if token:
        hdrs['Authorization'] = 'Bearer ' + token
    data = _mkbjson.dumps(payload, ensure_ascii=False).encode('utf-8') if payload is not None else None
    req = _mkbreq.Request(_MKB_BASE + path, data=data, method=method, headers=hdrs)
    with _mkbreq.urlopen(req, timeout=timeout) as r:
        return _mkbjson.loads(r.read().decode('utf-8'))

def _mkb_sync_assets(trigger='手动同步'):
    if not (_MKB_BASE and _MKB_PASS and _MKB_KB_ID):
        return {'ok': False, 'error': '未配置 MAXKB_URL / MAXKB_PASS / MAXKB_KB_ID 环境变量'}
    try:
        paras, asset_cnt = _mkb_build_asset_paragraphs()
        # 1. 登录 MaxKB 获取 Bearer Token
        login_r = _mkb_http('POST', '/admin/api/user/login', {'username': _MKB_USER, 'password': _MKB_PASS})
        tok = login_r.get('data')
        if isinstance(tok, dict):
            tok = tok.get('token', '')
        if not tok:
            return {'ok': False, 'error': f"MaxKB 登录失败：{login_r.get('message', '未返回 token')}"}
        # 2. 查找并清理旧的同名资产文档
        list_r = _mkb_http('GET', f'/admin/api/workspace/default/knowledge/{_MKB_KB_ID}/document/1/100', token=tok)
        recs = (list_r.get('data') or {}).get('records') or []
        old_ids = [x['id'] for x in recs if x.get('name') == _MKB_DOC_NAME and x.get('id')]
        if old_ids:
            _mkb_http('PUT', f'/admin/api/workspace/default/knowledge/{_MKB_KB_ID}/document/batch_delete', {'id_list': old_ids}, token=tok)
        # 3. 写入最新结构化分段文档（MaxKB 自动触发向量化）
        cr_r = _mkb_http('PUT', f'/admin/api/workspace/default/knowledge/{_MKB_KB_ID}/document/batch_create', [{'name': _MKB_DOC_NAME, 'paragraphs': paras}], token=tok, timeout=45)
        if cr_r.get('code') != 200:
            return {'ok': False, 'error': f"MaxKB 创建文档失败：{cr_r.get('message')}"}
        try:
            _v8_write_audit('system', trigger, 'AI知识库', '同步资产台账至MaxKB', f"已同步 {asset_cnt} 条资产（{len(paras)} 个分段）至 ITAdmin 后台管理与运维知识库", '127.0.0.1', 200)
        except Exception:
            pass
        return {'ok': True, 'asset_count': asset_cnt, 'segments': len(paras), 'doc_name': _MKB_DOC_NAME}
    except Exception as ex:
        return {'ok': False, 'error': str(ex)}

@app.get('/api/maxkb/embed-config')
def _mkb_api_embed_cfg(request: _MkbReq):
    _u, _err = _sec_verify(request, admin_only=False)
    if _err: return _err
    if not (_MKB_BASE and _MKB_ADMIN_TOKEN):
        return _MkbJsonResp({'ok': False, 'error': '未配置 MaxKB 浮窗环境变量'})
    from urllib.parse import urlparse as _mkb_up, quote as _mkb_q
    u = _mkb_up(_MKB_BASE)
    proto = u.scheme or 'http'
    host = u.netloc or '10.0.16.100:8090'
    src = f"{_MKB_BASE}/chat/api/embed?protocol={proto}&host={_mkb_q(host, safe='')}&token={_MKB_ADMIN_TOKEN}"
    return _MkbJsonResp({'ok': True, 'mode': 'admin', 'src': src})

@app.post('/api/maxkb/sync-assets')
def _mkb_api_sync(request: _MkbReq):
    _u, _err = _sec_verify(request, admin_only=True)
    if _err: return _err
    res = _mkb_sync_assets(trigger=_u.get('display_name') or _u.get('username') or '管理员')
    return _MkbJsonResp(res, status_code=200 if res.get('ok') else 500)

def _mkb_sync_loop():
    _mkbtime.sleep(20)
    last_day = ''
    try:
        _mkb_sync_assets(trigger='启动自动同步')
        last_day = _mkbdt.datetime.now(_MKB_CN_TZ).strftime('%Y-%m-%d')
    except Exception:
        pass
    while True:
        _mkbtime.sleep(600)
        try:
            now = _mkbdt.datetime.now(_MKB_CN_TZ)
            today = now.strftime('%Y-%m-%d')
            if now.hour == 3 and now.minute >= 10 and last_day != today:
                r = _mkb_sync_assets(trigger='每日定时同步')
                if r.get('ok'):
                    last_day = today
        except Exception:
            pass

try:
    _mkbth.Thread(target=_mkb_sync_loop, daemon=True).start()
except Exception as _mkbe:
    print('maxkb sync init warn:', _mkbe)
# === ITAdmin_MAXKB_SYNC_END ===

# === ITAdmin_IT_AUTO_RESTORE_START ===
def _auto_restore_it_assets_if_wiped():
    """若因误覆盖导入导致当前库 IT资产 为 0，自动从最新自动备份无损合并恢复 IT资产、流转历史与特殊名单，同时保留现有行政资产。"""
    try:
        bdir = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "backups")
        bak_fp = os.path.join(bdir, "assets_auto_latest.db")
        if not os.path.isfile(bak_fp):
            return
        cur_c = sqlite3.connect(DB_PATH)
        cur_c.row_factory = sqlite3.Row
        try:
            it_now = cur_c.execute("SELECT COUNT(*) FROM assets WHERE COALESCE(asset_domain,'IT资产')='IT资产'").fetchone()[0]
            if it_now > 0:
                return
            bak_c = sqlite3.connect(bak_fp)
            bak_c.row_factory = sqlite3.Row
            try:
                it_rows = [dict(r) for r in bak_c.execute("SELECT * FROM assets WHERE COALESCE(asset_domain,'IT资产')='IT资产' ORDER BY id ASC").fetchall()]
                if not it_rows:
                    return
                # 1. 先备份当前库现场（完整保留 office 刚导入的行政资产）
                snap_fp = os.path.join(bdir, f"assets_before_it_restore_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.db")
                snap_c = sqlite3.connect(snap_fp)
                try: cur_c.backup(snap_c)
                finally: snap_c.close()

                # 2. 按列无损合并恢复 IT 资产（不覆盖任何现有行政资产）
                cur_cols = [r[1] for r in cur_c.execute("PRAGMA table_info(assets)").fetchall() if r[1] != "id"]
                bak_cols = [r[1] for r in bak_c.execute("PRAGMA table_info(assets)").fetchall()]
                use_cols = [c for c in cur_cols if c in bak_cols]
                ph = ",".join(["?"] * len(use_cols))
                col_sql = ",".join(use_cols)
                id_map = {}
                for row in it_rows:
                    c2 = cur_c.execute(f"INSERT INTO assets({col_sql}) VALUES({ph})", [row.get(k) for k in use_cols])
                    id_map[row["id"]] = c2.lastrowid

                # 3. 恢复对应流转历史
                h_now = cur_c.execute("SELECT COUNT(*) FROM asset_history").fetchone()[0]
                if h_now == 0:
                    h_rows = [dict(r) for r in bak_c.execute("SELECT * FROM asset_history ORDER BY id ASC").fetchall()]
                    h_cols = [r[1] for r in cur_c.execute("PRAGMA table_info(asset_history)").fetchall() if r[1] != "id"]
                    bh_cols = [r[1] for r in bak_c.execute("PRAGMA table_info(asset_history)").fetchall()]
                    uh_cols = [c for c in h_cols if c in bh_cols]
                    h_ph = ",".join(["?"] * len(uh_cols))
                    h_csql = ",".join(uh_cols)
                    for hr in h_rows:
                        if hr.get("asset_id") in id_map:
                            hr["asset_id"] = id_map[hr["asset_id"]]
                        cur_c.execute(f"INSERT INTO asset_history({h_csql}) VALUES({h_ph})", [hr.get(k) for k in uh_cols])

                # 4. 恢复特殊/自备设备名单
                r_now = cur_c.execute("SELECT COUNT(*) FROM special_roster").fetchone()[0]
                if r_now == 0:
                    r_rows = [dict(r) for r in bak_c.execute("SELECT * FROM special_roster ORDER BY id ASC").fetchall()]
                    r_cols = [r[1] for r in cur_c.execute("PRAGMA table_info(special_roster)").fetchall() if r[1] != "id"]
                    br_cols = [r[1] for r in bak_c.execute("PRAGMA table_info(special_roster)").fetchall()]
                    ur_cols = [c for c in r_cols if c in br_cols]
                    r_ph = ",".join(["?"] * len(ur_cols))
                    r_csql = ",".join(ur_cols)
                    for rr in r_rows:
                        cur_c.execute(f"INSERT INTO special_roster({r_csql}) VALUES({r_ph})", [rr.get(k) for k in ur_cols])

                cur_c.commit()
                try:
                    _v8_write_audit('system', '自动恢复', '资产管理', '无损恢复IT资产', f"从 assets_auto_latest.db 恢复 IT资产 {len(it_rows)} 条（已完整保留现有行政资产）", '127.0.0.1', 200)
                except Exception:
                    pass
                print(f"[ITAdmin] Restored {len(it_rows)} IT assets from assets_auto_latest.db")
            finally:
                bak_c.close()
        finally:
            cur_c.close()
    except Exception as _re_err:
        print("auto restore IT assets warn:", _re_err)

_auto_restore_it_assets_if_wiped()
# === ITAdmin_IT_AUTO_RESTORE_END ===

@app.get("/", response_class=HTMLResponse)
def index(): return HTMLResponse(_sec_build_safe_html(HTML))