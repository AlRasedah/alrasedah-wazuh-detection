#!/usr/bin/env python3
"""Tests for rules/0940-active_directory_rules.xml. All events are synthetic.

Static checks:   python3 -m unittest tests.test_active_directory_rules -v
Live lab checks: WAZUH_CONTAINER=<manager container> python3 -m unittest tests.test_active_directory_rules -v

The live run needs docker, <logall_json>yes</logall_json> and the rule file loaded on the manager.
It sends raw Windows event XML to the analysisd queue, the way an agent does. Use a lab manager only.
"""

import itertools
import json
import os
import re
import subprocess
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_XML = REPO_ROOT / "rules" / "0940-active_directory_rules.xml"
ID_RANGE = range(119120, 119170)

N = itertools.count(1000)
SEC = ('Microsoft-Windows-Security-Auditing','Security')
def ev(eid,data,fail=False,prov=SEC,kw=None,level=0,host='lab-dc01.corp.test',raw=None,**k):
    r=next(N)
    kw=kw or ('0x8010000000000000' if fail else '0x8020000000000000')
    d=raw or '<EventData>'+''.join("<Data Name='%s'>%s</Data>"%(a,escape(str(b))) if b!='' else "<Data Name='%s'/>"%a for a,b in data.items())+'</EventData>'
    x=("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='%s' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>%s</EventID><Version>0</Version><Level>%d</Level><Task>14081</Task><Opcode>0</Opcode><Keywords>%s</Keywords><TimeCreated SystemTime='2026-12-27T21:00:00.0000000Z'/><EventRecordID>%d</EventRecordID><Correlation/><Execution ProcessID='700' ThreadID='800'/><Channel>%s</Channel><Computer>%s</Computer><Security/></System>%s</Event>"%(prov[0],eid,level,kw,r,prov[1],host,d))
    return dict(xml=x,rec=str(r),**k)

D='S-1-5-21-1004336348-1177238915-682003330'
KC='B:828:00020000200001AABB:CN=svc-web,OU=Service,DC=corp,DC=test'
C = []
def pos(rule,name,*e): C.append((name,rule,list(e)))
def neg(rule,name,*e): C.append((name,-rule,list(e)))
def ds(attr,val,dn='CN=svc-web,OU=Service,DC=corp,DC=test',oc='user',subj='j.doe',op='%%14674',eid=5136):
    return ev(eid,{'OpCorrelationID':'{0}','AppCorrelationID':'-','SubjectUserSid':D+'-1105','SubjectUserName':subj,'SubjectDomainName':'CORP','SubjectLogonId':'0x32004','DSName':'corp.test','DSType':'%%14676','ObjectDN':dn,'ObjectGUID':'{1}','ObjectClass':oc,'AttributeLDAPDisplayName':attr,'AttributeSyntaxOID':'2.5.5.12','AttributeValue':val,'OperationType':op})
def acct(eid,t,sid,subj='j.doe',uac='-',fail=False,**x):
    d={'TargetUserName':t,'TargetDomainName':'CORP','TargetSid':sid,'SubjectUserSid':D+'-1105','SubjectUserName':subj,'SubjectDomainName':'CORP','SubjectLogonId':'0x32004','PrivilegeList':'-','UserAccountControl':uac}
    d.update(x); return ev(eid,d,fail=fail)
def grp(eid,g,sid,subj='j.doe'):
    return ev(eid,{'MemberName':'CN=eve,OU=Staff,DC=corp,DC=test','MemberSid':D+'-1190','TargetUserName':g,'TargetDomainName':'CORP','TargetSid':sid,'SubjectUserSid':D+'-1105','SubjectUserName':subj,'SubjectDomainName':'CORP','SubjectLogonId':'0x1','PrivilegeList':'-'})
def krb(eid,user,status='0x0',pre='2',ip='::ffff:192.0.2.10',et='0x12',cert='',sid=D+'-1190',fail=False):
    return ev(eid,{'TargetUserName':user,'TargetDomainName':'CORP','TargetSid':sid,'ServiceName':'krbtgt','ServiceSid':D+'-502','TicketOptions':'0x40810010','Status':status,'TicketEncryptionType':et,'PreAuthType':pre,'IpAddress':ip,'IpPort':'49254','CertIssuerName':cert,'CertSerialNumber':'','CertThumbprint':''},fail=fail or status!='0x0')
def ntlm(user,st,ws): return ev(4776,{'PackageName':'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0','TargetUserName':user,'Workstation':ws,'Status':st},fail=True)
def logon(t,proc,user='j.doe',ip='::1',pkg='Negotiate',out='admin1'):
    return ev(4624,{'SubjectUserSid':D+'-1105','SubjectUserName':user,'SubjectDomainName':'CORP','SubjectLogonId':'0x1','TargetUserSid':D+'-1105','TargetUserName':user,'TargetDomainName':'CORP','TargetLogonId':'0x2','LogonType':t,'LogonProcessName':proc,'AuthenticationPackageName':pkg,'WorkstationName':'-','KeyLength':'0','IpAddress':ip,'IpPort':'0','TargetOutboundUserName':out,'TargetOutboundDomainName':'CORP','ElevatedToken':'%%1843'})
def lock(u,h): return ev(4740,{'TargetUserName':u,'TargetDomainName':h,'TargetSid':D+'-1190','SubjectUserSid':'S-1-5-18','SubjectUserName':'LAB-DC01$','SubjectDomainName':'CORP','SubjectLogonId':'0x3e7'})
def pol(eid,subj='j.doe',**x):
    d={'SubjectUserSid':D+'-1105','SubjectUserName':subj,'SubjectDomainName':'CORP','SubjectLogonId':'0x1'}; d.update(x); return ev(eid,d)
def task(name,ex,args): 
    return pol(4698,TaskName=name,TaskContent='<?xml version="1.0" encoding="UTF-16"?>\r\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n  <Actions Context="Author">\r\n    <Exec>\r\n      <Command>%s</Command>\r\n      <Arguments>%s</Arguments>\r\n    </Exec>\r\n  </Actions>\r\n</Task>'%(ex,args.replace('&','&amp;').replace('>','&gt;')))
def clr(eid,chan):
    return ev(eid,{},prov=('Microsoft-Windows-Eventlog',chan),kw='0x4020000000000000' if eid==1102 else '0x8000000000000000',level=4,raw="<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserSid>%s-1105</SubjectUserSid><SubjectUserName>j.doe</SubjectUserName><SubjectDomainName>CORP</SubjectDomainName></LogFileCleared></UserData>"%D)
ACL='O:DAG:DAD:AI(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;ED)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;BA)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;DD)(A;;RPWPCRCCLCLORCWOWDSW;;;DA)'
ROOT='DC=corp,DC=test'; POL='CN=Policies,CN=System,DC=corp,DC=test'

pos(119120,'key credential added by a user',ds('msDS-KeyCredentialLink',KC))
neg(119120,'computer registers its own key',ds('msDS-KeyCredentialLink',KC,dn='CN=WS01,OU=PCs,'+ROOT,oc='computer',subj='WS01$'))
neg(119120,'Entra Connect write-back',ds('msDS-KeyCredentialLink',KC,subj='MSOL_a1b2c3'))
neg(119120,'key credential removed',ds('msDS-KeyCredentialLink',KC,op='%%14675'))
pos(119121,'RBCD set on a server',ds('msDS-AllowedToActOnBehalfOfOtherIdentity','O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;%s-1200)'%D,dn='CN=SRV01,'+ROOT,oc='computer'))
neg(119121,'RBCD cleared',ds('msDS-AllowedToActOnBehalfOfOtherIdentity','x',op='%%14675'))
pos(119122,'constrained delegation target added',ds('msDS-AllowedToDelegateTo','cifs/lab-dc01.corp.test'))
neg(119122,'constrained delegation target removed',ds('msDS-AllowedToDelegateTo','cifs/lab-dc01.corp.test',op='%%14675'))
pos(119123,'AdminSDHolder ACL changed',ds('nTSecurityDescriptor',ACL,dn='CN=AdminSDHolder,CN=System,'+ROOT,oc='container'))
neg(119123,'ACL changed on an ordinary OU',ds('nTSecurityDescriptor',ACL,dn='OU=Staff,'+ROOT,oc='organizationalUnit'))
pos(119124,'domain root ACL changed, default replication holders',ds('nTSecurityDescriptor',ACL,dn=ROOT,oc='domainDNS'))
neg(119124,'domain root description changed',ds('description','lab',dn=ROOT,oc='domainDNS'))
pos(119125,'domain root ACL grants replication to a user',ds('nTSecurityDescriptor',ACL+'(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;%s-1190)'%D,dn=ROOT,oc='domainDNS'))
pos(119124,'domain root ACL, custom SID holds an unrelated right',ds('nTSecurityDescriptor',ACL+'(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;%s-1190)'%D,dn=ROOT,oc='domainDNS'))
pos(119126,'SPN added to a user',ds('servicePrincipalName','http/anything'))
neg(119126,'SPN added to a computer',ds('servicePrincipalName','HOST/ws01',oc='computer'))
neg(119126,'SQL Server self-registers its SPN',ds('servicePrincipalName','MSSQLSvc/sql01.corp.test:1433',subj='svc-sql'))
pos(119127,'logon script on a foreign share',ds('scriptPath','\\\\192.0.2.66\\share\\run.bat'))
pos(119127,'GPO path redirected',ds('gPCFileSysPath','\\\\files01.corp.test\\pub\\{AAAA}',dn='CN={AAAA},'+POL,oc='groupPolicyContainer'))
neg(119127,'logon script name in NETLOGON',ds('scriptPath','logon.bat'))
neg(119127,'logon script UNC in NETLOGON',ds('scriptPath','\\\\corp.test\\NETLOGON\\logon.bat'))
neg(119127,'normal GPO path',ds('gPCFileSysPath','\\\\corp.test\\SysVol\\corp.test\\Policies\\{AAAA}',dn='CN={AAAA},'+POL,oc='groupPolicyContainer'))
pos(119128,'Default Domain Controllers Policy edited',ds('versionNumber','12',dn='CN={6AC1786C-016F-11D2-945F-00C04fB984F9},'+POL,oc='groupPolicyContainer'))
neg(119128,'ordinary GPO edited',ds('versionNumber','12',dn='CN={0F0F0F0F-1111-2222-3333-444444444444},'+POL,oc='groupPolicyContainer'))
pos(119129,'GPO gains a scheduled task',ds('gPCMachineExtensionNames','[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]',dn='CN={0F0F0F0F-1111-2222-3333-444444444444},'+POL,oc='groupPolicyContainer'))
neg(119129,'GPO gains registry settings',ds('gPCMachineExtensionNames','[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]',dn='CN={0F0F0F0F-1111-2222-3333-444444444444},'+POL,oc='groupPolicyContainer'))
pos(119130,'GPO linked to Domain Controllers',ds('gPLink','[LDAP://cn={AAAA},'+POL+';0]',dn='OU=Domain Controllers,'+ROOT,oc='organizationalUnit'))
pos(119130,'GPO linked to the domain root',ds('gPLink','[LDAP://cn={AAAA},'+POL+';0]',dn=ROOT,oc='domainDNS'))
neg(119130,'GPO linked to a staff OU',ds('gPLink','[LDAP://cn={AAAA},'+POL+';0]',dn='OU=Staff,'+ROOT,oc='organizationalUnit'))
pos(119131,'pre-authentication disabled',acct(4738,'svc-old',D+'-1190',uac='\r\n\t\t%%2096',OldUacValue='0x210',NewUacValue='0x10210'))
neg(119131,'pre-authentication enabled again',acct(4738,'svc-old',D+'-1190',uac='\r\n\t\t%%2064'))
neg(119131,'password never expires set',acct(4738,'svc-old',D+'-1190',uac='\r\n\t\t%%2089'))
pos(119132,'unconstrained delegation on a server',acct(4742,'SRV01$',D+'-1201',uac='\r\n\t\t%%2093',ServicePrincipalNames='-'))
pos(119132,'protocol transition on a user',acct(4738,'svc-web',D+'-1190',uac='\r\n\t\t%%2098'))
neg(119132,'new domain controller promoted',acct(4742,'LAB-DC02$',D+'-1202',uac='\r\n\t\t%%2088\r\n\t\t%%2093',ServicePrincipalNames='-'))
neg(119132,'computer password change',acct(4742,'SRV01$',D+'-1201',subj='SRV01$',ServicePrincipalNames='-'))
pos(119133,'SID history added',acct(4765,'eve',D+'-1190',SourceUserName='x',SidList='-'))
pos(119133,'SID history attempt failed',acct(4766,'eve',D+'-1190',fail=True,SourceUserName='x'))
neg(119133,'ordinary account change',acct(4738,'eve',D+'-1190',DisplayName='Eve'))
pos(119134,'DSRM password set',pol(4794,Workstation='LAB-DC01',Status='0x0'))
neg(119134,'user changes own password',acct(4723,'eve',D+'-1190',subj='eve'))
pos(119135,'computer renamed without $',acct(4781,'x',D+'-1203',OldTargetUserName='WS99$',NewTargetUserName='LAB-DC01'))
neg(119135,'computer renamed normally',acct(4781,'x',D+'-1203',OldTargetUserName='WS99$',NewTargetUserName='WS100$'))
neg(119135,'user renamed',acct(4781,'x',D+'-1190',OldTargetUserName='eve',NewTargetUserName='eve.smith'))
pos(119136,'computer created through the quota',acct(4741,'NEW01$',D+'-1204',PrivilegeList='SeMachineAccountPrivilege'))
neg(119136,'computer created by delegated admin',acct(4741,'NEW02$',D+'-1205',subj='adm-join'))
pos(119137,'krbtgt password reset',acct(4724,'krbtgt',D+'-502'))
pos(119137,'Administrator password reset',acct(4724,'Administrator',D+'-500'))
neg(119137,'help desk resets a user',acct(4724,'eve',D+'-1190'))
neg(119137,'LAPS rotates a local administrator',acct(4724,'Administrator',D+'-500',subj='WS01$'))
pos(119138,'member added to Enterprise Key Admins',grp(4756,'Enterprise Key Admins',D+'-527'))
neg(119138,'member added to Backup Operators (stock 60176)',grp(4732,'Backup Operators','S-1-5-32-551'))
neg(119138,'member added to Enterprise Admins (stock 60167)',grp(4756,'Enterprise Admins',D+'-519'))
pos(119138,'member added to Key Admins',grp(4728,'Key Admins',D+'-526'))
neg(119138,'member added to an ordinary group',grp(4728,'Finance',D+'-1519'))
neg(119138,'member removed from Backup Operators',grp(4733,'Backup Operators','S-1-5-32-551'))
pos(119139,'member added to DnsAdmins',grp(4732,'DnsAdmins',D+'-1101'))
neg(119139,'member added to DnsUpdateProxy',grp(4728,'DnsUpdateProxy',D+'-1102'))
pos(119140,'member removed from Protected Users',grp(4729,'Protected Users',D+'-525'))
neg(119140,'member added to Protected Users',grp(4728,'Protected Users',D+'-525'))
pos(119141,'replication SPN on a workstation',acct(4742,'WS99$',D+'-1203',ServicePrincipalNames='\r\n\t\tHOST/WS99\r\n\t\tE3514235-4B06-11D1-AB04-00C04FC2DCD2/6aa1/corp.test\r\n\t\tGC/WS99/corp.test'))
neg(119141,'ordinary computer SPN change',acct(4742,'WS99$',D+'-1203',ServicePrincipalNames='\r\n\t\tHOST/WS99\r\n\t\tTERMSRV/WS99'))
pos(119142,'AS-REP without pre-authentication',krb(4768,'svc-old',pre='0',et='0x17'))
neg(119142,'normal TGT',krb(4768,'eve'))
neg(119142,'failed TGT for unknown user',krb(4768,'ghost',status='0x6',pre='0',ip='::ffff:192.0.2.90'))
pos(119143,'certificate TGT for the built-in administrator',krb(4768,'Administrator',pre='16',cert='corp-CA',sid=D+'-500'))
neg(119143,'smart card logon by a user',krb(4768,'eve',pre='15',cert='corp-CA'))
neg(119143,'password logon by the built-in administrator',krb(4768,'Administrator',sid=D+'-500'))
pos(119144,'type 9 logon through seclogo',logon('9','seclogo'))
neg(119144,'ordinary network logon',logon('3','Kerberos',ip='192.0.2.20',pkg='Kerberos'))
neg(119144,'runas with interactive logon',logon('2','seclogo'))
U=['user%02d'%i for i in range(1,30)]
pos(119145,'8 users, wrong password, one address',*[krb(4771,u,'0x18',ip='::ffff:192.0.2.51') for u in U[:8]])
neg(119145,'7 users from one address',*[krb(4771,u,'0x18',ip='::ffff:192.0.2.52') for u in U[:7]])
neg(119145,'one user retries 12 times',*[krb(4771,'eve','0x18',ip='::ffff:192.0.2.53') for _ in range(12)])
neg(119145,'8 users from 8 addresses',*[krb(4771,u,'0x18',ip='::ffff:192.0.2.%d'%(100+i)) for i,u in enumerate(U[:8])])
neg(119145,'expired passwords, one address',*[krb(4771,u,'0x17',ip='::ffff:192.0.2.54') for u in U[:9]])
pos(119146,'8 users over NTLM, one workstation',*[ntlm(u,'0xc000006a','KALI') for u in U[:8]])
neg(119146,'7 users over NTLM',*[ntlm(u,'0xc000006a','WS07') for u in U[:7]])
neg(119146,'one user over NTLM 12 times',*[ntlm('eve','0xc000006a','WS08') for _ in range(12)])
pos(119147,'5 accounts locked from one host',*[lock(u,'WS66') for u in U[:5]])
neg(119147,'4 accounts locked from one host',*[lock(u,'WS67') for u in U[:4]])
neg(119147,'one account locked repeatedly',*[lock('eve','WS68') for _ in range(7)])
pos(119148,'Security log cleared',clr(1102,'Security'))
neg(119148,'System log cleared (stock rule)',clr(104,'System'))
pos(119149,'success auditing removed by a user',pol(4719,CategoryId='%%8274',SubcategoryId='%%12807',AuditPolicyChanges='%%8448, %%8450'))
neg(119149,'success auditing added',pol(4719,CategoryId='%%8274',SubcategoryId='%%12807',AuditPolicyChanges='%%8449'))
neg(119149,'group policy refresh on the DC',pol(4719,subj='LAB-DC01$',AuditPolicyChanges='%%8448'))
neg(119149,'object SACL changed',pol(4907,ObjectName='C:\\x',ObjectType='File'))
pos(119150,'trust created',pol(4706,DomainName='evil.test'))
neg(119150,'trust updated by the DC itself',pol(4716,subj='LAB-DC01$',DomainName='child.corp.test'))
pos(119151,'lockout policy changed',pol(4739,LockoutThreshold='0'))
neg(119151,'machine account password change',acct(4742,'WS99$',D+'-1203',subj='WS99$'))
pos(119152,'encoded PowerShell task',task('\\Upd','powershell.exe','-nop -w hidden -enc '+'SQBFAFgA'*8))
pos(119152,'atexec style task',task('\\aBcDeFgH','cmd.exe','/C whoami > %windir%\\Temp\\aBcDeFgH.tmp 2>&1'))
neg(119152,'OneDrive updater task',task('\\OneDrive Standalone Update','%localappdata%\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe',''))
neg(119152,'signed script task',task('\\Backup','powershell.exe','-ExecutionPolicy RemoteSigned -File C:\\Scripts\\backup.ps1'))
pos(119153,'UPN in request attributes',pol(4887,RequestId='41',Requester='CORP\\eve',Attributes='\nCertificateTemplate:WebServer\nSAN:upn=administrator@corp.test\nccm:ws01.corp.test',Disposition='3',Subject='CN=eve'))
neg(119153,'DNS SAN on a web certificate',pol(4887,RequestId='42',Requester='CORP\\SRV01$',Attributes='\nCertificateTemplate:WebServer\nSAN:dns=www.corp.test',Disposition='3'))
neg(119153,'autoenrolled user certificate',pol(4887,RequestId='43',Requester='CORP\\eve',Attributes='\nCertificateTemplate:User\nccm:ws01.corp.test',Disposition='3'))
pos(119154,'CA audit filter changed',pol(4885,AuditFilter='0'))
neg(119154,'certificate revoked',pol(4870,SerialNumber='1',Reason='0'))
pos(119155,'template security updated',pol(4900,TemplateInternalName='User',TemplateVersion='3.1'))
neg(119155,'template loaded',pol(4898,TemplateInternalName='User',TemplateVersion='3.1'))
def tgs(u,s,et='0x17'): return ev(4769,{'TargetUserName':u+'@CORP.TEST','TargetDomainName':'CORP.TEST','ServiceName':s,'ServiceSid':D+'-1300','TicketOptions':'0x40810000','TicketEncryptionType':et,'IpAddress':'::ffff:192.0.2.77','IpPort':'50000','Status':'0x0'})
def dsa(user,mask,props): return ev(4662,{'SubjectUserSid':D+'-1190','SubjectUserName':user,'ObjectServer':'DS','AccessMask':mask,'Properties':props})
GCA='%%7688\r\n\t\t{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}\r\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}'
pos(119156,'DCSync by a user',dsa('eve','0x100',GCA))
neg(119156,'replication between domain controllers',dsa('LAB-DC02$','0x100',GCA))
neg(119156,'Entra Connect sync',dsa('MSOL_a1b2c3','0x100',GCA))
neg(119156,'ordinary directory access',dsa('eve','0x10','%%7685 {bf967a86-0de6-11d0-a285-00aa003049e2}'))
pos(119157,'one RC4 ticket for a service account',tgs('finn','svc-01'))
neg(119157,'AES tickets',*[tgs('dan','svc-%02d'%i,'0x12') for i in range(6)])
neg(119157,'RC4 tickets for computers',*[tgs('dan','WS%02d$'%i) for i in range(9)])
pos(119158,'RC4 tickets for 6 service accounts',*[tgs('eve','svc-%02d'%i) for i in range(6)])
neg(119158,'RC4 tickets for 5 service accounts',*[tgs('bob','svc-%02d'%i) for i in range(5)])
MAIN, C = C, []
pos(119145,'8 unknown users, one address',*[krb(4768,u,'0x6',ip='::ffff:192.0.2.61') for u in U[:8]])
pos(119146,'8 unknown users over NTLM',*[ntlm(u,'0xc0000064','KALI') for u in U[:8]])
LATER = C


INJECT = """
import json,socket,sys,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); s.connect('/var/ossec/queue/sockets/queue')
for x in json.load(sys.stdin):
    s.send(('f:[001] (lab-dc01) any->EventChannel:'+json.dumps({'Message':'synthetic','Event':x})).encode()); time.sleep(0.002)
"""


class StaticChecks(unittest.TestCase):
    def setUp(self):
        self.rules = ET.parse(RULES_XML).getroot().findall("rule")

    def test_ids_in_range_and_unique_across_repo(self):
        ids = [int(r.get("id")) for r in self.rules]
        self.assertTrue(all(i in ID_RANGE for i in ids))
        every = [i for p in (REPO_ROOT / "rules").glob("*.xml") for i in re.findall(r'<rule id="(\d+)"', p.read_text(encoding="utf-8"))]
        self.assertEqual(len(every), len(set(every)))

    def test_every_rule_has_a_positive_and_a_benign_case(self):
        cases = {r for _, r, _ in MAIN + LATER}
        for rule in self.rules:
            i = int(rule.get("id"))
            self.assertIn(i, cases)
            if i not in (119125,):
                self.assertIn(-i, cases)


@unittest.skipUnless(os.environ.get("WAZUH_CONTAINER"), "set WAZUH_CONTAINER to run against a lab manager")
class LiveLab(unittest.TestCase):
    PY = "/var/ossec/framework/python/bin/python3"

    def sh(self, *cmd, **kw):
        return subprocess.run(["docker", "exec", "-i", os.environ["WAZUH_CONTAINER"], *cmd], check=True, capture_output=True, text=True, **kw).stdout

    def send(self, cases):
        self.sh(self.PY, "-c", INJECT, input=json.dumps([e["xml"] for _, _, es in cases for e in es]))
        time.sleep(4)

    def test_cases(self):
        start = int(self.sh("wc", "-c", "/var/ossec/logs/archives/archives.json").split()[0])
        self.send(MAIN)
        time.sleep(61)
        self.send(LATER)
        hits = {}
        for line in self.sh("tail", "-c", f"+{start + 1}", "/var/ossec/logs/archives/archives.json").splitlines():
            if '"windows_eventchannel"' in line:
                j = json.loads(line)
                hits[j["data"]["win"]["system"]["eventRecordID"]] = int(j.get("rule", {}).get("id", 0))
        for name, rule, events in MAIN + LATER:
            with self.subTest(rule=rule, case=name):
                got = [hits.get(e["rec"]) for e in events]
                self.assertNotIn(None, got, "event did not reach the manager")
                ours = [g for g in got if g in ID_RANGE]
                if rule < 0:
                    self.assertNotIn(-rule, ours)
                elif rule == 119158:
                    self.assertEqual(ours.count(rule), 1)
                else:
                    self.assertEqual(ours, [rule])


if __name__ == "__main__":
    unittest.main()
