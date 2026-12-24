import csv
import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from cyberrisk.db import init,connect,hash_password,utc
from cyberrisk.risk import score,tier,asset_values,today
from cyberrisk.server import make_server

class Unit(unittest.TestCase):
    def test_risk_formula(self):
        self.assertEqual(score(10,5,True,True),10)
        self.assertEqual(score(5,3,False,False),4.8)
        self.assertEqual(tier(9),"critical")
        self.assertEqual(tier(7),"high")
        self.assertEqual(tier(4),"medium")
        self.assertEqual(tier(3.9),"low")
    def test_validation(self):
        with self.assertRaises(ValueError):
            asset_values({"name":"a","owner":"b","type":"server","criticality":9})
        with self.assertRaises(ValueError):
            asset_values({"name":"a","owner":"b","type":"server","criticality":False})

class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.path=Path(cls.tmp.name)/"test.db"
        init(cls.path)
        c=connect(cls.path)
        for user,role in [("admin","admin"),("analyst","analyst"),("viewer","viewer")]:
            c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)",(user,hash_password("test-only-password"),role,utc()))
        c.commit();c.close()
        cls.server=make_server(cls.path,0)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join();cls.tmp.cleanup()
    def req(self,method,path,body=None,h=None):
        headers=dict(h or {})
        if body is not None:
            headers["Content-Type"]="application/json";body=json.dumps(body)
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=8)
        try:
            conn.request(method,path,body,headers)
            res=conn.getresponse();raw=res.read()
            return res.status,json.loads(raw) if res.getheader("Content-Type","").startswith("application/json") else raw,dict(res.getheaders())
        finally:conn.close()
    def login(self,user="admin"):
        status,data,headers=self.req("POST","/api/login",{"username":user,"password":"test-only-password"})
        self.assertEqual(status,200)
        return {"Cookie":headers["Set-Cookie"].split(";")[0],"X-CSRF-Token":data["csrf"]}
    def asset(self,h,name):
        d={"name":name,"type":"server","owner":"IT","criticality":5,"exposed":True,"notes":""}
        st,r,_=self.req("POST","/api/assets",d,h);self.assertEqual(st,200);return r["id"]
    def finding(self,h,aid,ref):
        d={"asset_id":aid,"reference":ref,"title":"Synthetic test finding","base_score":9.8,"exploited":True,"due":"2020-01-01","evidence":"Test evidence","remediation":"Test remediation","assignee":"IT"}
        st,r,_=self.req("POST","/api/findings",d,h);self.assertEqual(st,200);return r["id"],d
    def test_auth_csrf_roles(self):
        self.assertEqual(self.req("GET","/api/findings")[0],401)
        h=self.login("viewer")
        self.assertEqual(self.req("GET","/api/assets",h=h)[0],200)
        self.assertEqual(self.req("POST","/api/assets",{},h)[0],403)
        self.assertEqual(self.req("GET","/api/audit",h=h)[0],403)
        h=self.login("analyst")
        self.assertEqual(self.req("POST","/api/demo",{},{"Cookie":h["Cookie"]})[0],403)
        self.assertEqual(self.req("POST","/api/users",{},h)[0],403)
        self.assertEqual(self.req("POST","/api/logout",{},h)[0],200)
        self.assertEqual(self.req("GET","/api/me",h=h)[0],401)
    def test_asset_finding_workflow(self):
        h=self.login();aid=self.asset(h,"workflow-server");fid,d=self.finding(h,aid,"TEST-1")
        f=self.req("GET",f"/api/findings/{fid}",h=h)[1]["finding"]
        self.assertEqual(f["risk"],9.9)
        self.assertEqual(self.req("POST","/api/findings",d,h)[0],409)
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/status",{"status":"resolved","note":""},h)[0],400)
        for status in ("in_progress","resolved","open"):
            self.assertEqual(self.req("POST",f"/api/findings/{fid}/status",{"status":status,"note":"Test verification"},h)[0],200)
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/note",{"note":"Reviewed"},h)[0],200)
        d["base_score"]=5;d["note"]="Revised assessment"
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/edit",d,h)[0],200)
        result=self.req("GET",f"/api/findings/{fid}",h=h)[1]
        self.assertEqual(result["finding"]["risk"],7)
        self.assertEqual(len(result["history"]),6)
        updated={"name":"workflow-server","type":"server","owner":"IT","criticality":1,"exposed":False}
        self.assertEqual(self.req("POST",f"/api/assets/{aid}",updated,h)[0],200)
        self.assertEqual(self.req("GET",f"/api/findings/{fid}",h=h)[1]["finding"]["risk"],4.1)
        self.assertTrue(any(x["id"]==fid for x in self.req("GET","/api/findings?severity=medium&q=TEST-1",h=h)[1]))
    def test_report(self):
        h=self.login();aid=self.asset(h,"report-server");fid,_=self.finding(h,aid,"REPORT")
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/status",{"status":"resolved","note":"Verified"},h)[0],200)
        status,r,_=self.req("GET","/api/report",h=h)
        self.assertEqual(status,200)
        self.assertGreaterEqual(r["statuses"]["resolved"],1)
        self.assertEqual(sum(o["total"] for o in r["owners"]),sum(r["statuses"].values()))

    def test_risk_acceptance_permissions(self):
        admin=self.login();analyst=self.login("analyst")
        aid=self.asset(admin,"acceptance");fid,d=self.finding(admin,aid,"ACCEPT")
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/status",{"status":"accepted","note":"Decision"},analyst)[0],403)
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/status",{"status":"accepted","note":"Admin approval"},admin)[0],200)
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/status",{"status":"open","note":"Reopen"},analyst)[0],403)
        self.assertEqual(self.req("POST",f"/api/findings/{fid}/edit",dict(d,note="Edit"),analyst)[0],403)
    def test_import_transaction_export(self):
        h=self.login();self.asset(h,"import-server")
        header="asset,reference,title,base_score,exploited,evidence,remediation,assignee,due\n"
        row="import-server,CSV-1,=2+2,7.5,false,Lab,Update,IT,\n"
        invalid="absent-asset,CSV-2,Invalid,7,false,Lab,Update,IT,\n"
        self.assertEqual(self.req("POST","/api/import",{"csv":header+row+invalid},h)[0],400)
        self.assertEqual(self.req("POST","/api/import",{"csv":header+row},h)[1],{"inserted":1,"duplicates":0})
        self.assertEqual(self.req("POST","/api/import",{"csv":header+row},h)[1],{"inserted":0,"duplicates":1})
        status,raw,headers=self.req("GET","/api/export",h=h)
        self.assertEqual(status,200)
        self.assertIn("attachment",headers["Content-Disposition"])
        table=list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
        self.assertEqual(next(r for r in table if r["reference"]=="CSV-1")["title"],"'=2+2")
    def test_demo_idempotence_and_dashboard(self):
        h=self.login()
        self.assertEqual(self.req("POST","/api/demo",{},h)[1],{"assets":4,"findings":7})
        self.assertEqual(self.req("POST","/api/demo",{},h)[1],{"assets":0,"findings":0})
        d=self.req("GET","/api/overview",h=h)[1]
        self.assertGreaterEqual(d["critical"],2)
        self.assertGreaterEqual(d["overdue"],2)
        self.assertGreaterEqual(d["active"],7)
        self.assertEqual(sum(d["distribution"].values()),d["active"])
        self.assertEqual(sum(sum(row) for row in d["matrix"]),d["active"])
    def test_validation_and_security_headers(self):
        h=self.login();aid=self.asset(h,"validation")
        for value in ("NaN",11,-1,True):
            self.assertEqual(self.req("POST","/api/findings",{"asset_id":aid,"reference":"INVALID","title":"Bad","base_score":value},h)[0],400)
        status,body,headers=self.req("GET","/")
        self.assertEqual(status,200);self.assertIn(b"CyberRisk",body);self.assertIn("Content-Security-Policy",headers)
        self.assertEqual(self.req("GET","/",h={"Host":"example.org"})[0],403)
        self.assertEqual(self.req("POST","/api/login",{},{"Origin":"http://example.org"})[0],403)
        self.assertEqual(self.req("GET","/../db.py")[0],404)
    def test_create_user_and_audit(self):
        h=self.login()
        self.assertEqual(self.req("POST","/api/users",{"username":"new-viewer","role":"viewer","password":"test-only-password"},h)[0],200)
        self.assertEqual(self.req("GET","/api/me",h=self.login("new-viewer"))[1]["role"],"viewer")
        audit=self.req("GET","/api/audit",h=h)[1]
        self.assertTrue(any(r["action"]=="user_create" for r in audit))

if __name__=="__main__":unittest.main()
