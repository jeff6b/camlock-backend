from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import psycopg2
import os
import json
import secrets
import pathlib
from datetime import datetime, timedelta, timezone

app = FastAPI(title="Vile Dashboard")

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r".*",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = pathlib.Path(__file__).parent
DASHBOARD_HTML_PATH = BASE_DIR / "dashboard.html"


def load_dashboard() -> str:
    if DASHBOARD_HTML_PATH.exists():
        return DASHBOARD_HTML_PATH.read_text(encoding="utf-8")
    return "<h1 style='color:#fff;background:#000;padding:40px'>Missing: dashboard.html</h1>"


DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://neondb_owner:npg_S7hoDMeaw2cQ@ep-wandering-dream-ah21egpt-pooler.c-3.us-east-1.aws.neon.tech/neondb?sslmode=require",
)


def get_db():
    return psycopg2.connect(DATABASE_URL)


def _now() -> str:
    return datetime.now().isoformat()


def _sid(request: Request) -> Optional[str]:
    return request.headers.get("x-session-id") or request.cookies.get("session_id")


def _expired(exp_iso: Optional[str]) -> bool:
    if not exp_iso or exp_iso == "never":
        return False
    try:
        return datetime.now() > datetime.fromisoformat(exp_iso)
    except Exception:
        return False


def _resolve_session(cur, session_id: Optional[str]):
    if not session_id:
        return None
    cur.execute("SELECT license_key, expires_at FROM login_sessions WHERE session_id=%s", (session_id,))
    row = cur.fetchone()
    if not row:
        return None
    lic_key, exp = row
    if _expired(exp):
        cur.execute("DELETE FROM login_sessions WHERE session_id=%s", (session_id,))
        return None
    return lic_key


def _require_license(cur, request: Request) -> str:
    session_id = _sid(request)
    lic_key = _resolve_session(cur, session_id)
    if not lic_key:
        raise HTTPException(status_code=401, detail="Not authenticated")
    cur.execute("SELECT active, expires_at FROM licenses WHERE license_key=%s", (lic_key,))
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="License no longer exists")
    active, exp = row
    if not active:
        raise HTTPException(status_code=403, detail="License inactive")
    if _expired(exp):
        raise HTTPException(status_code=403, detail="License expired")
    return lic_key


def _validate_client(cur, client_id: str, session_token: str) -> str:
    if not client_id or not session_token:
        raise HTTPException(status_code=400, detail="client_id and session_token required")
    cur.execute(
        "SELECT authenticated, license_key FROM clients WHERE client_id=%s AND session_token=%s",
        (client_id, session_token),
    )
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid client credentials")
    authenticated, lic_key = row
    if not authenticated or not lic_key:
        raise HTTPException(status_code=401, detail="Client not authenticated")
    cur.execute("SELECT active, expires_at FROM licenses WHERE license_key=%s", (lic_key,))
    lrow = cur.fetchone()
    if not lrow:
        raise HTTPException(status_code=401, detail="License no longer exists")
    active, exp = lrow
    if not active:
        raise HTTPException(status_code=403, detail="License inactive")
    if _expired(exp):
        raise HTTPException(status_code=403, detail="License expired")
    return lic_key


def _ensure_tables():
    try:
        db = get_db()
        cur = db.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS activity (
            id SERIAL PRIMARY KEY,
            license_key TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL)""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_activity_license ON activity(license_key, created_at DESC)")
        cur.execute("""CREATE TABLE IF NOT EXISTS commands (
            id SERIAL PRIMARY KEY,
            license_key TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL,
            consumed INTEGER DEFAULT 0)""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_commands_pending ON commands(license_key, consumed, id)")
        cur.execute("""CREATE TABLE IF NOT EXISTS quick_tokens (
            id SERIAL PRIMARY KEY,
            license_key TEXT NOT NULL,
            token TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            last_used TEXT)""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_quick_tokens_license ON quick_tokens(license_key)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_quick_tokens_token ON quick_tokens(token)")
        cur.execute("""CREATE TABLE IF NOT EXISTS click_profiles (
            id SERIAL PRIMARY KEY,
            license_key TEXT NOT NULL,
            name TEXT NOT NULL,
            data TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL)""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_click_profiles_license ON click_profiles(license_key, updated_at DESC)")
        cur.execute("""CREATE TABLE IF NOT EXISTS calibration_status (
            license_key TEXT PRIMARY KEY,
            data TEXT NOT NULL,
            updated_at TEXT NOT NULL)""")
        db.commit()
        db.close()
    except Exception:
        pass


_ensure_tables()


class LicenseLogin(BaseModel):
    license_key: str
    token: str

class ActivityBody(BaseModel):
    action: str
    detail: Optional[str] = None

class CommandBody(BaseModel):
    action: str
    detail: Optional[str] = None

class ClientCfgReq(BaseModel):
    client_id: str
    session_token: str

class ClientCfgSave(ClientCfgReq):
    config: dict

class ClientLoadCfg(ClientCfgReq):
    config_name: str

class ClientProfileSave(ClientCfgReq):
    profile: dict

class ClientProfileDelete(ClientCfgReq):
    profile_id: Optional[str] = None
    profile_name: Optional[str] = None

class ClientProfileStatus(ClientCfgReq):
    weapons: Optional[dict] = None
    samples: Optional[int] = None
    active: Optional[bool] = None
    done: Optional[bool] = None

class QuickCmdToken(BaseModel):
    token: str
    action: str

class QuickCmd(BaseModel):
    license_key: str
    action: str
    secret: str


@app.post("/api/login")
async def login(request: Request, data: LicenseLogin):
    key = (data.license_key or "").strip()
    tok = (data.token or "").strip()
    if not key or not tok:
        raise HTTPException(status_code=400, detail="License key and token required")

    db = get_db()
    cur = db.cursor()
    try:
        cur.execute(
            "SELECT license_key, hwid, hwid_resets, active, expires_at, discord_id FROM licenses WHERE license_key=%s",
            (key,),
        )
        row = cur.fetchone()
        if not row:
            db.close()
            raise HTTPException(status_code=401, detail="Invalid license key")
        lic_key, bound_hwid, hwid_resets, active, exp, lic_discord = row
        if not active:
            db.close()
            raise HTTPException(status_code=403, detail="License inactive")
        if _expired(exp):
            db.close()
            raise HTTPException(status_code=403, detail="License expired")

        cur.execute("SELECT discord_id FROM redeem_tokens WHERE token=%s AND license_key=%s",
                    (tok, lic_key))
        trow = cur.fetchone()
        if not trow:
            db.close()
            raise HTTPException(status_code=401, detail="Invalid token for this license")
        tok_discord = trow[0]
        if lic_discord and tok_discord and lic_discord != tok_discord:
            db.close()
            raise HTTPException(status_code=403, detail="Token does not belong to this license")

        if not bound_hwid:
            new_hwid = secrets.token_hex(16)
            cur.execute("UPDATE licenses SET hwid=%s, last_login=%s WHERE license_key=%s",
                        (new_hwid, _now(), lic_key))
        else:
            cur.execute("UPDATE licenses SET last_login=%s WHERE license_key=%s", (_now(), lic_key))

        session_id = secrets.token_hex(16)
        exp_iso = (datetime.now() + timedelta(days=30)).isoformat()
        cur.execute(
            """INSERT INTO login_sessions (session_id, license_key, created_at, expires_at, ip_address)
               VALUES (%s, %s, %s, %s, %s)""",
            (session_id, lic_key, _now(), exp_iso, request.client.host if request.client else None),
        )
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (lic_key, "login", None, _now()),
        )
        db.commit()
        creds = _client_creds(cur, lic_key)
        db.close()

        resp = JSONResponse({
            "valid": True,
            "license_key": lic_key,
            "expires_at": exp,
            "hwid_resets": hwid_resets or 0,
            "session_id": session_id,
            "client_id": str(creds[0]) if creds else None,
            "session_token": creds[1] if creds else None,
        })
        resp.set_cookie("session_id", session_id, httponly=True, max_age=2592000, samesite="lax")
        resp.set_cookie("license_key", lic_key, httponly=True, max_age=2592000, samesite="lax")
        return resp
    except HTTPException:
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=f"login failed: {e}")


def _client_creds(cur, lic_key: str):
    try:
        cur.execute("SAVEPOINT client_creds")
        cur.execute(
            """SELECT client_id, session_token FROM clients
               WHERE license_key=%s
                 AND COALESCE(authenticated::text, '') IN ('true', 't', '1')
               ORDER BY client_id DESC LIMIT 1""",
            (lic_key,),
        )
        row = cur.fetchone()
        cur.execute("RELEASE SAVEPOINT client_creds")
        return row
    except Exception:
        try:
            cur.execute("ROLLBACK TO SAVEPOINT client_creds")
        except Exception:
            pass
        return None


@app.get("/api/me")
async def me(request: Request):
    session_id = _sid(request)
    if not session_id:
        return {"authenticated": False}
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _resolve_session(cur, session_id)
        if not lic_key:
            db.close()
            return {"authenticated": False}
        cur.execute(
            "SELECT license_key, hwid, hwid_resets, active, expires_at, created_at FROM licenses WHERE license_key=%s",
            (lic_key,),
        )
        row = cur.fetchone()
        creds = None
        if row:
            creds = _client_creds(cur, row[0])
        db.close()
        if not row:
            return {"authenticated": False}
        lic_key, hwid, resets, active, exp, created = row
        out = {
            "authenticated": True,
            "license_key": lic_key,
            "hwid": hwid,
            "hwid_resets": resets or 0,
            "expires_at": exp,
            "created_at": created,
            "active": active,
        }
        if creds:
            out["client_id"] = str(creds[0])
            out["session_token"] = creds[1]
        return out
    except Exception:
        try: db.close()
        except: pass
        return {"authenticated": False}


@app.post("/api/logout")
async def logout(request: Request):
    session_id = _sid(request)
    if session_id:
        try:
            db = get_db()
            cur = db.cursor()
            cur.execute("DELETE FROM login_sessions WHERE session_id=%s", (session_id,))
            db.commit()
            db.close()
        except Exception:
            pass
    resp = JSONResponse({"success": True})
    resp.delete_cookie("session_id")
    resp.delete_cookie("license_key")
    return resp


@app.post("/api/client/config")
async def client_get_config(data: ClientCfgReq):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        cur.execute("SELECT config FROM settings WHERE key=%s", (key,))
        row = cur.fetchone()
        db.close()
        if not row:
            return {}
        try:
            return json.loads(row[0])
        except Exception:
            return {}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/config/save")
async def client_save_config(data: ClientCfgSave):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        cur.execute(
            """INSERT INTO settings (key, config) VALUES (%s, %s)
               ON CONFLICT (key) DO UPDATE SET config = EXCLUDED.config""",
            (key, json.dumps(data.config)),
        )
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (key, "client_config_saved", None, _now()),
        )
        db.commit()
        db.close()
        return {"success": True}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/configs")
async def client_list_configs(data: ClientCfgReq):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        cur.execute(
            """SELECT id, config_name, visibility, created_at
               FROM saved_configs WHERE license_key=%s ORDER BY created_at DESC""",
            (key,),
        )
        rows = cur.fetchall()
        db.close()
        return {"configs": [
            {"id": r[0], "name": r[1], "visibility": r[2] or "private", "created_at": r[3]}
            for r in rows
        ]}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/configs/load")
async def client_load_config(data: ClientLoadCfg):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        cur.execute(
            "SELECT config_data FROM saved_configs WHERE license_key=%s AND config_name=%s",
            (key, data.config_name.strip()),
        )
        row = cur.fetchone()
        if not row:
            db.close()
            raise HTTPException(status_code=404, detail="Saved config not found")
        cfg_json = row[0]
        cur.execute(
            """INSERT INTO settings (key, config) VALUES (%s, %s)
               ON CONFLICT (key) DO UPDATE SET config = EXCLUDED.config""",
            (key, cfg_json),
        )
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (key, "config_loaded", data.config_name[:60], _now()),
        )
        db.commit()
        db.close()
        try:
            return json.loads(cfg_json)
        except Exception:
            return {}
    except HTTPException:
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/profiles")
async def client_list_profiles(data: ClientCfgReq):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        cur.execute(
            """SELECT id, name, data, created_at, updated_at
               FROM click_profiles WHERE license_key=%s
               ORDER BY updated_at DESC""",
            (key,),
        )
        rows = cur.fetchall()
        db.close()
        out = []
        for pid_, name, data_json, created, updated in rows:
            try:
                doc = json.loads(data_json) if data_json else {}
            except Exception:
                doc = {}
            if not isinstance(doc, dict):
                continue
            doc["id"] = pid_
            doc["name"] = name
            doc["created_at"] = created
            doc["updated_at"] = updated
            out.append(doc)
        return {"profiles": out}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/profiles/save")
async def client_save_profile(data: ClientProfileSave):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        prof = dict(data.profile or {})
        if not isinstance(prof.get("weapons"), dict) or not prof.get("weapons"):
            raise HTTPException(status_code=400, detail="profile.weapons must be a non-empty object")
        now = _now()
        raw_id = prof.pop("id", None)
        name = str(prof.pop("name", "") or "").strip()
        created = prof.pop("created_at", None)
        prof.pop("updated_at", None)
        payload = json.dumps(prof)

        row = None
        if raw_id is not None:
            try:
                cur.execute("SELECT id, name, created_at FROM click_profiles WHERE id=%s AND license_key=%s",
                            (int(raw_id), key))
                row = cur.fetchone()
            except (TypeError, ValueError):
                row = None
        if row is None and name:
            cur.execute("SELECT id, name, created_at FROM click_profiles WHERE license_key=%s AND name=%s",
                        (key, name[:60]))
            row = cur.fetchone()
        if row:
            keep_name = name or row[1]
            cur.execute("UPDATE click_profiles SET name=%s, data=%s, updated_at=%s WHERE id=%s",
                        (keep_name, payload, now, row[0]))
            out_id = row[0]
        else:
            if not name:
                name = datetime.now().strftime("Recording %b %d %H:%M")
            cur.execute(
                """INSERT INTO click_profiles (license_key, name, data, created_at, updated_at)
                   VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                (key, name[:60], payload, str(created or now), now),
            )
            out_id = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (key, "profile_saved", None, now),
        )
        db.commit()
        db.close()
        return {"success": True, "id": out_id}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/profiles/delete")
async def client_delete_profile(data: ClientProfileDelete):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        deleted = 0
        pid_raw = (data.profile_id or "").strip()
        pname = (data.profile_name or "").strip()
        if pid_raw:
            try:
                cur.execute("DELETE FROM click_profiles WHERE id=%s AND license_key=%s", (int(pid_raw), key))
                deleted = cur.rowcount
            except (TypeError, ValueError):
                deleted = 0
        if not deleted and pname:
            cur.execute("DELETE FROM click_profiles WHERE license_key=%s AND name=%s", (key, pname))
            deleted = cur.rowcount
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (key, "profile_deleted", pname[:60] or None, _now()),
        )
        db.commit()
        db.close()
        return {"success": True, "deleted": deleted}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/profiles/status")
async def client_profile_status(data: ClientProfileStatus):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        pushing = (data.weapons is not None or data.samples is not None
                   or data.active is not None or data.done is not None)
        if pushing:
            payload = json.dumps({
                "weapons": data.weapons or {},
                "samples": data.samples or 0,
                "active": bool(data.active),
                "done": bool(data.done),
            })
            cur.execute(
                """INSERT INTO calibration_status (license_key, data, updated_at)
                   VALUES (%s, %s, %s)
                   ON CONFLICT (license_key) DO UPDATE
                     SET data = EXCLUDED.data, updated_at = EXCLUDED.updated_at""",
                (key, payload, _now()),
            )
            db.commit()
            db.close()
            return {"success": True}
        cur.execute("SELECT data, updated_at FROM calibration_status WHERE license_key=%s", (key,))
        row = cur.fetchone()
        db.close()
        if not row:
            return {"status": None}
        try:
            status = json.loads(row[0])
        except Exception:
            status = {}
        status["updated_at"] = row[1]
        return {"status": status}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/command")
async def enqueue_command(request: Request, data: CommandBody):
    if not data.action:
        raise HTTPException(status_code=400, detail="action required")
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            """INSERT INTO commands (license_key, action, detail, created_at, consumed)
               VALUES (%s, %s, %s, %s, 0)""",
            (lic_key, data.action[:40], (data.detail or "")[:120] or None, _now()),
        )
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (lic_key, data.action[:40], (data.detail or "")[:120] or None, _now()),
        )
        if data.action.strip().lower() == "calibrate":
            cur.execute("DELETE FROM calibration_status WHERE license_key=%s", (lic_key,))
        db.commit()
        db.close()
        return {"success": True}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/client/commands")
async def client_pull_commands(data: ClientCfgReq):
    db = get_db()
    cur = db.cursor()
    try:
        key = _validate_client(cur, (data.client_id or "").strip(), (data.session_token or "").strip())
        cur.execute(
            """SELECT id, action, detail FROM commands
               WHERE license_key=%s AND consumed=0 ORDER BY id ASC LIMIT 50""",
            (key,),
        )
        rows = cur.fetchall()
        if rows:
            ids = [r[0] for r in rows]
            cur.execute("UPDATE commands SET consumed=1 WHERE id = ANY(%s)", (ids,))
            db.commit()
        db.close()
        return {"commands": [{"id": r[0], "action": r[1], "detail": r[2]} for r in rows]}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


VALID_QUICK_ACTIONS = ("inject", "streamproof_on", "streamproof_off", "panic", "selfdestruct")


def _enqueue_for_license(cur, lic_key: str, action: str):
    cur.execute(
        """INSERT INTO commands (license_key, action, detail, created_at, consumed)
           VALUES (%s, %s, %s, %s, 0)""",
        (lic_key, action, None, _now()),
    )
    cur.execute(
        "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
        (lic_key, action, None, _now()),
    )


@app.post("/api/quick/token")
async def get_quick_token(request: Request):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            "SELECT token, created_at FROM quick_tokens WHERE license_key=%s ORDER BY id ASC LIMIT 1",
            (lic_key,),
        )
        row = cur.fetchone()
        if row:
            token, created = row
        else:
            token = "vq_" + secrets.token_urlsafe(32)
            created = _now()
            cur.execute(
                "INSERT INTO quick_tokens (license_key, token, created_at, last_used) VALUES (%s, %s, %s, %s)",
                (lic_key, token, created, None),
            )
            cur.execute(
                "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
                (lic_key, "quick_token_created", None, _now()),
            )
        db.commit()
        db.close()
        return {"token": token, "created_at": created}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/quick/token/rotate")
async def rotate_quick_token(request: Request):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute("DELETE FROM quick_tokens WHERE license_key=%s", (lic_key,))
        token = "vq_" + secrets.token_urlsafe(32)
        created = _now()
        cur.execute(
            "INSERT INTO quick_tokens (license_key, token, created_at, last_used) VALUES (%s, %s, %s, %s)",
            (lic_key, token, created, None),
        )
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (lic_key, "quick_token_rotated", None, _now()),
        )
        db.commit()
        db.close()
        return {"token": token, "created_at": created}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/quick/run")
async def quick_run(data: QuickCmdToken):
    action = (data.action or "").strip().lower()
    if action not in VALID_QUICK_ACTIONS:
        raise HTTPException(status_code=400, detail="invalid action")
    tok = (data.token or "").strip()
    if not tok:
        raise HTTPException(status_code=400, detail="token required")

    db = get_db()
    cur = db.cursor()
    try:
        cur.execute(
            "SELECT license_key FROM quick_tokens WHERE token=%s",
            (tok,),
        )
        row = cur.fetchone()
        if not row:
            db.close()
            raise HTTPException(status_code=401, detail="invalid token")
        lic_key = row[0]

        cur.execute("SELECT active, expires_at FROM licenses WHERE license_key=%s", (lic_key,))
        lrow = cur.fetchone()
        if not lrow:
            db.close()
            raise HTTPException(status_code=401, detail="license no longer exists")
        active, exp = lrow
        if not active:
            db.close()
            raise HTTPException(status_code=403, detail="license inactive")
        if _expired(exp):
            db.close()
            raise HTTPException(status_code=403, detail="license expired")

        _enqueue_for_license(cur, lic_key, action)
        cur.execute("UPDATE quick_tokens SET last_used=%s WHERE token=%s", (_now(), tok))
        db.commit()
        db.close()
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


LEGACY_SIRI_SECRET = os.environ.get("SIRI_SECRET", "")

@app.post("/api/quick-command")
async def quick_command(data: QuickCmd):
    if not LEGACY_SIRI_SECRET or (data.secret or "") != LEGACY_SIRI_SECRET:
        raise HTTPException(status_code=401, detail="bad secret")
    action = (data.action or "").strip().lower()
    if action not in VALID_QUICK_ACTIONS:
        raise HTTPException(status_code=400, detail="invalid action")
    key = (data.license_key or "").strip()
    if not key:
        raise HTTPException(status_code=400, detail="license_key required")
    db = get_db()
    cur = db.cursor()
    try:
        cur.execute("SELECT license_key FROM licenses WHERE license_key=%s", (key,))
        if not cur.fetchone():
            db.close()
            raise HTTPException(status_code=404, detail="license not found")
        _enqueue_for_license(cur, key, action)
        db.commit()
        db.close()
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/stats")
async def stats(request: Request):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)

        cur.execute(
            "SELECT created_at, expires_at FROM login_sessions WHERE license_key=%s ORDER BY created_at ASC",
            (lic_key,),
        )
        rows = cur.fetchall()

        now = datetime.now()
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

        sessions_total = len(rows)
        total_minutes_all = 0.0
        total_minutes_month = 0.0
        active_days = set()

        for created_iso, expires_iso in rows:
            try:
                created = datetime.fromisoformat(created_iso)
            except Exception:
                continue
            try:
                expires = datetime.fromisoformat(expires_iso)
            except Exception:
                expires = created
            end = min(expires, now)
            if end <= created:
                dur_min = 0.0
            else:
                dur_min = (end - created).total_seconds() / 60.0
            total_minutes_all += dur_min
            if created >= month_start:
                total_minutes_month += dur_min
            active_days.add(created.date())

        if active_days:
            days_span = (now.date() - min(active_days)).days + 1
            days_span = max(1, days_span)
            avg_hours_per_day = (total_minutes_all / 60.0) / days_span
        else:
            avg_hours_per_day = 0.0

        streak = 0
        d = now.date()
        while d in active_days:
            streak += 1
            d = d - timedelta(days=1)

        this_month_hours = total_minutes_month / 60.0

        db.close()
        return {
            "avg_hours_per_day": round(avg_hours_per_day, 2),
            "sessions": sessions_total,
            "this_month_hours": round(this_month_hours, 2),
            "streak_days": streak,
        }
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/activity")
async def get_activity(request: Request, limit: int = 20):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            "SELECT action, detail, created_at FROM activity WHERE license_key=%s ORDER BY created_at DESC LIMIT %s",
            (lic_key, max(1, min(limit, 5000))),
        )
        rows = cur.fetchall()
        db.close()
        out = []
        for action, detail, created in rows:
            out.append({"action": action, "detail": detail, "created_at": created})
        return {"activity": out}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/activity")
async def add_activity(request: Request, data: ActivityBody):
    if not data.action:
        raise HTTPException(status_code=400, detail="action required")
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (lic_key, data.action[:40], (data.detail or "")[:120] or None, _now()),
        )
        db.commit()
        db.close()
        return {"success": True}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/config")
async def get_config(request: Request):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute("SELECT config FROM settings WHERE key=%s", (lic_key,))
        row = cur.fetchone()
        db.close()
        if not row:
            return {}
        try:
            return json.loads(row[0])
        except Exception:
            return {}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception:
        try: db.close()
        except: pass
        return {}


@app.post("/api/config")
async def set_config(request: Request, data: dict):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            """INSERT INTO settings (key, config) VALUES (%s, %s)
               ON CONFLICT (key) DO UPDATE SET config = EXCLUDED.config""",
            (lic_key, json.dumps(data)),
        )
        db.commit()
        db.close()
        return {"status": "ok"}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/configs")
async def list_saved(request: Request):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            """SELECT id, config_name, config_data, visibility, created_at
               FROM saved_configs WHERE license_key=%s ORDER BY created_at DESC""",
            (lic_key,),
        )
        rows = cur.fetchall()
        db.close()
        out = []
        for row in rows:
            cid, name, data_json, vis, created = row
            try: data = json.loads(data_json) if data_json else {}
            except Exception: data = {}
            out.append({"id": cid, "name": name, "data": data,
                        "visibility": vis or "private", "created_at": created})
        return {"configs": out}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/configs")
async def create_saved(request: Request, data: dict):
    name = (data.get("name") or "").strip()
    cfg = data.get("data")
    vis = (data.get("visibility") or "private").strip().lower()
    if vis not in ("private", "public"): vis = "private"
    if not name:
        raise HTTPException(status_code=400, detail="Name required")
    if not isinstance(cfg, dict):
        raise HTTPException(status_code=400, detail="Config required")
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            """INSERT INTO saved_configs (license_key, config_name, config_data, visibility, created_at)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (license_key, config_name) DO UPDATE
                 SET config_data = EXCLUDED.config_data,
                     visibility = EXCLUDED.visibility
               RETURNING id""",
            (lic_key, name[:60], json.dumps(cfg), vis, _now()),
        )
        new_id = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO activity (license_key, action, detail, created_at) VALUES (%s, %s, %s, %s)",
            (lic_key, "config_saved", name[:60], _now()),
        )
        db.commit()
        db.close()
        return {"success": True, "id": new_id}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/configs/{config_id}")
async def delete_saved(request: Request, config_id: int):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute("DELETE FROM saved_configs WHERE id=%s AND license_key=%s", (config_id, lic_key))
        db.commit()
        db.close()
        return {"success": True}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/configs/{config_id}/visibility")
async def set_visibility(request: Request, config_id: int, data: dict):
    vis = (data.get("visibility") or "private").strip().lower()
    if vis not in ("private", "public"):
        raise HTTPException(status_code=400, detail="Invalid visibility")
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute("UPDATE saved_configs SET visibility=%s WHERE id=%s AND license_key=%s",
                    (vis, config_id, lic_key))
        db.commit()
        db.close()
        return {"success": True}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/community/configs")
async def list_community(request: Request):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute(
            """SELECT id, author, name, description, config_data, likes, created_at
               FROM community_configs ORDER BY created_at DESC""",
        )
        rows = cur.fetchall()
        cur.execute("SELECT config_id FROM community_likes WHERE author_license=%s", (lic_key,))
        liked = [r[0] for r in cur.fetchall()]
        db.close()
        out = []
        for row in rows:
            cid, author, name, desc, cfg_json, likes, created = row
            try: cfg = json.loads(cfg_json) if cfg_json else {}
            except Exception: cfg = {}
            out.append({"id": cid, "author": author, "name": name,
                        "description": desc or "", "config_data": cfg,
                        "likes": likes or 0, "created_at": created})
        return {"configs": out, "liked_ids": liked}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/community/configs")
async def create_community(request: Request, data: dict):
    name = (data.get("name") or "").strip()
    desc = (data.get("description") or "").strip()
    cfg = data.get("config_data")
    if not name:
        raise HTTPException(status_code=400, detail="Name required")
    if not cfg or not isinstance(cfg, dict):
        raise HTTPException(status_code=400, detail="Config data required")
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        author = f"{lic_key[:6]}…{lic_key[-4:]}" if len(lic_key) > 12 else lic_key
        cur.execute(
            """INSERT INTO community_configs (author, name, description, config_data, likes, created_at)
               VALUES (%s, %s, %s, %s, 0, %s) RETURNING id""",
            (author, name[:60], desc[:500], json.dumps(cfg), _now()),
        )
        new_id = cur.fetchone()[0]
        db.commit()
        db.close()
        return {"success": True, "id": new_id}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/community/configs/{config_id}/like")
async def toggle_like(request: Request, config_id: int):
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute("SELECT id FROM community_likes WHERE config_id=%s AND author_license=%s",
                    (config_id, lic_key))
        existing = cur.fetchone()
        if existing:
            cur.execute("DELETE FROM community_likes WHERE id=%s", (existing[0],))
            cur.execute("UPDATE community_configs SET likes = GREATEST(likes - 1, 0) WHERE id=%s",
                        (config_id,))
            liked = False
        else:
            cur.execute(
                "INSERT INTO community_likes (config_id, author_license, created_at) VALUES (%s, %s, %s)",
                (config_id, lic_key, _now()),
            )
            cur.execute("UPDATE community_configs SET likes = likes + 1 WHERE id=%s", (config_id,))
            liked = True
        cur.execute("SELECT likes FROM community_configs WHERE id=%s", (config_id,))
        row = cur.fetchone()
        likes = row[0] if row else 0
        db.commit()
        db.close()
        return {"success": True, "liked": liked, "likes": likes}
    except HTTPException:
        try: db.close()
        except: pass
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/community/configs/save-mine")
async def save_community_to_mine(request: Request, data: dict):
    cid = data.get("community_config_id")
    if not cid:
        raise HTTPException(status_code=400, detail="Missing config id")
    db = get_db()
    cur = db.cursor()
    try:
        lic_key = _require_license(cur, request)
        cur.execute("SELECT name, config_data FROM community_configs WHERE id=%s", (cid,))
        row = cur.fetchone()
        if not row:
            db.close()
            raise HTTPException(status_code=404, detail="Config not found")
        base_name, cfg_json = row
        name = base_name
        suffix = 1
        while True:
            cur.execute("SELECT id FROM saved_configs WHERE license_key=%s AND config_name=%s",
                        (lic_key, name))
            if not cur.fetchone():
                break
            name = f"{base_name} ({suffix})"
            suffix += 1
        cur.execute(
            """INSERT INTO saved_configs (license_key, config_name, config_data, visibility, created_at)
               VALUES (%s, %s, %s, %s, %s)""",
            (lic_key, name, cfg_json, "private", _now()),
        )
        db.commit()
        db.close()
        return {"success": True, "name": name}
    except HTTPException:
        raise
    except Exception as e:
        try: db.close()
        except: pass
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    return HTMLResponse(load_dashboard())


@app.get("/api/keepalive")
def keepalive():
    return {"status": "alive", "timestamp": datetime.now().isoformat()}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
