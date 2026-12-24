"""Risk register validation, import and reporting; no active scanning."""
import csv
import io
import math
from datetime import date, datetime, timedelta, timezone
from .db import utc, rows, audit

TYPES=("server","workstation","network","application","cloud","other")
STATES=("open","in_progress","resolved","accepted")
LEVELS=("critical","high","medium","low")
CSV_FIELDS=("asset","reference","title","base_score","exploited","evidence","remediation","assignee","due")
def today():
    return datetime.now(timezone.utc).date().isoformat()

def string(v,label,maxlen=200,required=True):
    if not isinstance(v,str) or len(v)>maxlen or (required and not v.strip()):
        raise ValueError("Invalid "+label)
    return v.strip()

def boolean(v,label):
    if type(v) is bool: return int(v)
    if type(v) is int and v in (0,1): return v
    if isinstance(v,str) and v.lower() in ("true","false","1","0","yes","no"):
        return int(v.lower() in ("true","1","yes"))
    raise ValueError("Invalid "+label)

def tier(score):
    return "critical" if score>=9 else "high" if score>=7 else "medium" if score>=4 else "low"

def score(base,criticality,exposed,exploited):
    return round(min(10,base*.6+criticality*.6+exposed*.5+exploited*.5),1)

def asset_values(d):
    name=string(d.get("name"),"asset name",120)
    kind=d.get("type")
    if kind not in TYPES: raise ValueError("Invalid asset type")
    crit=d.get("criticality")
    if isinstance(crit,str) and crit in "12345" and len(crit)==1: crit=int(crit)
    if type(crit) is not int or not 1<=crit<=5: raise ValueError("Criticality must be 1–5")
    return name,kind,string(d.get("owner"),"owner",120),crit,boolean(d.get("exposed",False),"exposed"),string(d.get("notes",""),"notes",2000,False)

def finding_values(c,d,asset):
    ref=string(d.get("reference"),"reference",100)
    title=string(d.get("title"),"title",200)
    b=d.get("base_score")
    if isinstance(b,bool): raise ValueError("Invalid base score")
    try: base=float(b)
    except (TypeError,ValueError): raise ValueError("Invalid base score")
    if not math.isfinite(base) or not 0<=base<=10: raise ValueError("Base score must be 0–10")
    exploited=boolean(d.get("exploited",False),"exploited")
    due=d.get("due","")
    if not due:
        days={"critical":7,"high":30,"medium":60,"low":90}[tier(score(base,asset["criticality"],asset["exposed"],exploited))]
        due=(date.fromisoformat(today())+timedelta(days=days)).isoformat()
    else:
        try:
            if date.fromisoformat(due).isoformat()!=due: raise ValueError()
        except (TypeError,ValueError): raise ValueError("Due date must be YYYY-MM-DD")
    return (asset["id"],ref,title,base,exploited,string(d.get("evidence",""),"evidence",5000,False),
            string(d.get("remediation",""),"remediation",5000,False),string(d.get("assignee",""),"assignee",120,False),due)

def add_finding(c,d,asset,actor,skip_duplicate=False):
    v=finding_values(c,d,asset)
    sql="INSERT INTO findings(asset_id,reference,title,base_score,exploited,evidence,remediation,assignee,due,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
    if skip_duplicate: sql+=" ON CONFLICT(asset_id,reference) DO NOTHING"
    cur=c.execute(sql,(*v,utc(),utc()))
    if not cur.rowcount: return None
    fid=cur.lastrowid
    c.execute("INSERT INTO history(finding_id,actor,action,note,timestamp) VALUES(?,?,?,?,?)",(fid,actor,"created","Finding registered",utc()))
    return fid

def register(c,params):
    clauses=[]; args=[]
    for key in ("status","asset_id"):
        val=params.get(key,[""])[0]
        if val:
            if key=="status" and val not in STATES: raise ValueError("Unknown status")
            if key=="asset_id" and (not val.isascii() or not val.isdigit() or len(val)>10): raise ValueError("Invalid asset")
            clauses.append(key+"=?");args.append(val)
    search=params.get("q",[""])[0][:120].strip()
    if search:
        clauses.append("(title LIKE ? OR reference LIKE ? OR asset LIKE ? OR assignee LIKE ?)")
        args.extend(["%"+search+"%"]*4)
    severity=params.get("severity",[""])[0]
    if severity:
        thresholds={"critical":"risk>=9","high":"risk>=7 AND risk<9","medium":"risk>=4 AND risk<7","low":"risk<4"}
        if severity not in thresholds: raise ValueError("Unknown severity")
        clauses.append("("+thresholds[severity]+")")
    return rows(c,"SELECT * FROM risk_register"+(" WHERE "+" AND ".join(clauses) if clauses else "")+" ORDER BY CASE WHEN status IN ('open','in_progress') THEN 0 ELSE 1 END,risk DESC,due,id LIMIT 500",args)

def dashboard(c):
    active=rows(c,"SELECT id,asset,asset_id,criticality,exposed,risk,exploited,due,status,title,reference FROM risk_register WHERE status IN ('open','in_progress') ORDER BY risk DESC,due")
    distribution={k:0 for k in LEVELS}
    matrix=[[0]*4 for _ in range(5)]
    for f in active:
        level=tier(f["risk"]);distribution[level]+=1
        matrix[5-f["criticality"]][LEVELS.index(level)]+=1
    total=c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    done=c.execute("SELECT COUNT(*) FROM findings WHERE status='resolved'").fetchone()[0]
    return {"assets":c.execute("SELECT COUNT(*) FROM assets").fetchone()[0],"active":len(active),
            "overdue":sum(f["due"]<today() for f in active),"critical":distribution["critical"],
            "exploited":sum(f["exploited"] for f in active),"resolved":done,"total":total,
            "distribution":distribution,"matrix":matrix,"priorities":active[:8],"date":today()}

def import_csv(c,content,actor):
    if not isinstance(content,str) or not content.strip(): raise ValueError("CSV is empty")
    try:
        reader=csv.DictReader(io.StringIO(content, newline=""),strict=True)
        if not reader.fieldnames or len(set(reader.fieldnames))!=len(reader.fieldnames) or not set(CSV_FIELDS).issubset(reader.fieldnames):
            raise ValueError("CSV must contain the required columns")
        added=duplicates=0
        for i,d in enumerate(reader,1):
            if i>500: raise ValueError("Maximum 500 rows per import")
            if None in d or any(v is None for v in d.values()): raise ValueError("Missing or extra field at row "+str(i))
            a=c.execute("SELECT * FROM assets WHERE name=?",(string(d["asset"],"asset",120),)).fetchone()
            if not a: raise ValueError("Unknown asset at row "+str(i))
            fid=add_finding(c,d,a,actor,True)
            added+=fid is not None;duplicates+=fid is None
    except csv.Error as exc: raise ValueError("Invalid CSV") from exc
    audit(c,actor,"import",f"{added} inserted; {duplicates} duplicates")
    return {"inserted":added,"duplicates":duplicates}

def export_csv(c):
    buffer=io.StringIO(newline="")
    writer=csv.writer(buffer)
    keys=("asset","reference","title","base_score","risk","criticality","exposed","exploited","status","assignee","due","remediation","evidence")
    writer.writerow(keys)
    for r in c.execute("SELECT * FROM risk_register ORDER BY risk DESC,id"):
        # Protect spreadsheet viewers against formula injection.
        writer.writerow([("'"+str(r[k])) if isinstance(r[k],str) and r[k].lstrip().startswith(("=","+","-","@")) else r[k] for k in keys])
    return buffer.getvalue().encode("utf-8-sig")

def demo(c,actor):
    assets=[("demo-payments","application","Finance",5,1),("demo-edge","network","Infrastructure",5,1),("demo-workstation","workstation","IT operations",2,0),("demo-internal","server","Platform",4,0)]
    count=0
    for name,kind,owner,crit,exp in assets:
        cur=c.execute("INSERT INTO assets(name,type,owner,criticality,exposed,notes,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(name) DO NOTHING",(name,kind,owner,crit,exp,"Synthetic training asset",utc()))
        count+=cur.rowcount
    findings=[("demo-payments","DEMO-001","Outdated authentication component",9.8,True,-3),("demo-edge","DEMO-002","Unsupported edge firmware",9.3,True,3),("demo-internal","DEMO-003","Missing security update",8.1,False,12),("demo-workstation","DEMO-004","Legacy application version",5.2,False,45),("demo-payments","DEMO-005","Weak security configuration",6.5,False,-2),("demo-internal","DEMO-006","Excessive service permissions",7.0,False,14),("demo-workstation","DEMO-007","Unnecessary service",2.5,False,60)]
    added=0
    for name,ref,title,base,exploited,days in findings:
        a=c.execute("SELECT * FROM assets WHERE name=?",(name,)).fetchone()
        if a["notes"]!="Synthetic training asset": continue
        d={"reference":ref,"title":title,"base_score":base,"exploited":exploited,"evidence":"Synthetic demonstration; not a verified vulnerability.","assignee":a["owner"],"remediation":"Review affected software, validate the issue, apply approved changes and retest.","due":(date.fromisoformat(today())+timedelta(days=days)).isoformat()}
        added+=add_finding(c,d,a,actor,True) is not None
    audit(c,actor,"demo",f"{count} assets, {added} synthetic findings")
    return {"assets":count,"findings":added}

def report(c):
    """Snapshot based on actual register data, grouped by asset owner."""
    totals={"open":0,"in_progress":0,"resolved":0,"accepted":0}
    groups={}
    resolved_on_time=0
    for f in c.execute("SELECT * FROM risk_register"):
        status=f["status"]
        totals[status]+=1
        g=groups.setdefault(f["asset_owner"],{"owner":f["asset_owner"],"total":0,"active":0,"overdue":0,"critical":0,"resolved":0,"accepted":0})
        g["total"]+=1
        if status in ("open","in_progress"):
            g["active"]+=1
            g["overdue"]+=f["due"]<today()
            g["critical"]+=f["risk"]>=9
        elif status=="resolved":
            g["resolved"]+=1
            # Status history records the latest resolution, not a later note or edit.
            resolution=c.execute("SELECT timestamp FROM history WHERE finding_id=? AND action IN ('open → resolved','in_progress → resolved','accepted → resolved') ORDER BY id DESC LIMIT 1",(f["id"],)).fetchone()
            if resolution and resolution["timestamp"][:10]<=f["due"]: resolved_on_time+=1
        else: g["accepted"]+=1
    return {"date":today(),"statuses":totals,"owners":sorted(groups.values(),key=lambda x:(-x["overdue"],-x["critical"],x["owner"])),"resolved_on_time":resolved_on_time}
