"""Policy workflows use simulated kernel/evidence/auth adapters, never real hooks."""
import copy
from dataclasses import asdict
import json
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from operations.broker import Broker, BrokerService
from operations.registry import ActionRegistry, Privilege
from operations.service import Execution, Observation
from security.events import normalize
from security.policy import Authority
from security.policy_daemon import handle
from security.response import Responses, ResponseWorker
from test_application import MemoryStore
from test_broker import PeerDouble, LedgerDouble, SystemDouble
from test_operations_service import MemoryAudit


class SimulatedKernel:
    real=False
    boot,host,digest="boot","host","simulated-program"
    def __init__(self,clock):self.clock,self.rows,self.denial,self.qualification=clock,{},True,True
    def qualified(self):return self.qualification
    def contains(self,policy):return self.rows.get(policy["id"])==policy["expires_ns"]
    def scope_available(self,*args):return True
    def install(self,policy):self.rows[policy["id"]]=policy["expires_ns"]
    def remove(self,policy):self.rows.pop(policy["id"],None)
    def verify_denial(self,policy):return self.denial and self.contains(policy) and self.clock()<policy["expires_ns"]


class ResponsePolicyTests(unittest.TestCase):
    def setUp(self):
        self.now=1_000_000_000
        self.clock=lambda:self.now
        self.store=MemoryStore();self.kernel=SimulatedKernel(self.clock)
        self.event=normalize({"event_type":"network_connect","payload":{"pid":123,"uid":1000,"start_ns":50,
                             "monotonic_ns":100,"protocol":6,"dest_ip":"127.0.0.1","dest_port":4444}},"host","boot",source="kernel")
        self.event["received_ns"]=self.now
        self.event["received_boottime_ns"]=self.now
        config={"owner_uid":1000,"targets":[{"address":"127.0.0.1","port":4444}],"max_duration":300,"max_active":4,"auto_enabled":False}
        self.authority=Authority(config,self.store,self.kernel,lambda key:copy.deepcopy(self.event) if key==self.event["id"] else None,clock=self.clock)
        self.params={"policy_id":str(uuid4()),"event_id":self.event["id"],"address":"127.0.0.1","port":4444,"duration":60}

    def test_first_response_verification_recurrence_expiry_and_revocation(self):
        policy=self.authority.apply(1000,self.params,str(uuid4()))
        self.assertEqual(policy["state"],"installed")
        self.assertEqual(policy["verification_origin"],"simulated")
        self.assertTrue(self.authority.verify(policy["id"])["verified"])
        self.assertEqual(self.store.get("policy",policy["id"])["state"],"active")
        # Known recurrence is matched by the installed kernel adapter; no model exists here.
        self.assertTrue(self.kernel.verify_denial(policy))
        self.now+=61_000_000_000
        self.assertFalse(self.kernel.verify_denial(policy))
        self.authority.tick()
        self.assertEqual(self.store.get("policy",policy["id"])["state"],"expired")
        self.authority.revoke(1000,{"policy_id":policy["id"]},str(uuid4()))
        self.assertTrue(self.authority.verify(policy["id"])["verified"])

    def test_scope_wrong_user_stale_or_forged_evidence_and_unqualified_kernel(self):
        for key,value in (("address","127.0.0.2"),("port",4445),("duration",301),("actor_uid",1000)):
            changed=dict(self.params);changed[key]=value
            with self.assertRaises((ValueError,PermissionError)):self.authority.preview(1000,changed)
        with self.assertRaises(PermissionError):self.authority.preview(1001,self.params)
        for key,value in (("source","simulated"),("boot","other"),("uid",1001),("identity_quality","incomplete_or_simulated")):
            prior=self.event[key];self.event[key]=value
            with self.assertRaises(PermissionError):self.authority.preview(1000,self.params)
            self.event[key]=prior
        self.now+=121_000_000_000
        with self.assertRaises(PermissionError):self.authority.preview(1000,self.params)
        self.now=1_000_000_000;self.kernel.qualification=False
        with self.assertRaises(PermissionError):self.authority.preview(1000,self.params)
        self.assertFalse(self.kernel.rows)

    def test_failed_containment_never_promotes_and_policy_ids_cannot_replay(self):
        policy=self.authority.apply(1000,self.params,str(uuid4()))
        self.kernel.denial=False
        self.assertFalse(self.authority.verify(policy["id"])["verified"])
        self.assertEqual(self.store.get("policy",policy["id"])["state"],"installed")
        with self.assertRaises(ValueError):self.authority.apply(1000,self.params,str(uuid4()))

    def test_auto_owner_limits_are_root_config_and_user_wire_cannot_grant_them(self):
        with self.assertRaises(PermissionError):self.authority.automatic(1000,self.params,str(uuid4()),"digest")
        self.authority.config["auto_enabled"]=True
        proof=self.authority.automatic(1000,self.params,str(uuid4()),"digest")
        self.assertTrue(proof["authorized"])
        request={"version":1,"method":"apply","actor_uid":1000,"parameters":self.params,"operation_id":str(uuid4())}
        with self.assertRaises(PermissionError):handle(self.authority,1000,request,MemoryAudit())
        request["authenticated"]=True
        with self.assertRaises(ValueError):handle(self.authority,1000,request,MemoryAudit())
        self.assertFalse(self.kernel.rows)

    def rehash(self):
        self.authority.config_hash=Authority(self.authority.config,self.store,self.kernel,lambda key:None,clock=self.clock).config_hash

    def test_crash_restore_requires_validated_root_policy_auto_limits_and_original_expiry(self):
        self.authority.config["auto_enabled"]=True;self.rehash()
        policy=self.authority.apply(1000,self.params,str(uuid4()));self.authority.verify(policy["id"])
        self.kernel.rows.clear();self.authority.tick()
        self.assertTrue(self.kernel.contains(policy))
        # A changed root configuration (here: automatic mode switched off) is not the one the
        # policy was authorized under, so a lost map entry needs review instead of a reinstall.
        self.authority.config["auto_enabled"]=False;self.rehash()
        self.kernel.rows.clear();self.authority.tick()
        self.assertEqual(self.store.get("policy",policy["id"])["state"],"review_required")

    def test_daemon_restart_restores_owner_approved_blocks_with_automatic_mode_off(self):
        # Analysis 6 Dec 2026, item 5: a restarted policy daemon starts with an empty kernel map.
        # Manual (owner-approved) blocks used to become review_required and stop blocking.
        self.assertFalse(self.authority.config["auto_enabled"])
        installed=self.authority.apply(1000,self.params,str(uuid4()))            # not yet verified
        other=dict(self.params,policy_id=str(uuid4()),port=4445)
        self.authority.targets.add(("127.0.0.1",4445))
        self.event["target"]={"address":"127.0.0.1","port":4445}
        active=self.authority.apply(1000,other,str(uuid4()));self.authority.verify(active["id"])
        self.assertEqual(self.store.get("policy",active["id"])["state"],"active")
        expires={p["id"]:p["expires_ns"] for p in (installed,active)}
        self.kernel.rows.clear();self.authority.tick()
        for policy in (installed,active):
            self.assertTrue(self.kernel.contains(policy),policy["id"])
            self.assertEqual(self.store.get("policy",policy["id"])["expires_ns"],expires[policy["id"]])  # original expiry
        # Never restored under a different program digest or an unqualified kernel.
        for change in ("digest","qualification"):
            self.kernel.rows.clear()
            if change=="digest":self.kernel.digest="other-program"
            else:self.kernel.qualification=False
            self.authority.tick()
            self.assertFalse(self.kernel.rows,change)
            self.assertEqual(self.store.get("policy",active["id"])["state"],"review_required",change)
            self.kernel.digest,self.kernel.qualification="simulated-program",True
            for policy in (installed,active):
                row=self.store.get("policy",policy["id"]);row["state"]="active";self.store.put("policy",row["id"],row)
        self.now+=61_000_000_000;self.kernel.rows.clear();self.authority.tick()
        self.assertFalse(self.kernel.rows)
        self.assertEqual(self.store.get("policy",installed["id"])["state"],"expired")

    def test_policy_daemon_qualifies_the_kernel_once_per_boot_at_startup(self):
        from security.policy_daemon import startup_qualify
        logged=[]
        def log(text,**_):logged.append(text)
        kernel=Mock();kernel.qualified.return_value=True
        self.assertTrue(startup_qualify(kernel,log));kernel.qualify.assert_not_called()
        kernel.qualified.return_value=False;kernel.qualify.return_value={"cases":["deny","deny-v4mapped"]}
        self.assertTrue(startup_qualify(kernel,log));kernel.qualify.assert_called_once()
        self.assertIn("deny-v4mapped",logged[-1])
        kernel.qualify.side_effect=RuntimeError("Scoped kernel denial bypassed through mptcp")
        self.assertFalse(startup_qualify(kernel,log))               # daemon keeps running, blocks refused
        self.assertIn("bypassed through mptcp",logged[-1])

    def test_enforcement_program_covers_every_way_to_start_the_scoped_connection(self):
        # Real proof is the per-boot qualification on a BPF LSM kernel (deny-v4mapped,
        # deny-mptcp, deny-fastopen). Offline, check that the program and the qualification agree.
        from pathlib import Path
        from security import kernel
        source=Path(kernel.__file__).with_name("enforce.c").read_text()
        for needed in ("LSM_PROBE(socket_connect","LSM_PROBE(socket_sendmsg","AF_INET6","IPPROTO_MPTCP","0xffff0000","msg->msg_name"):
            self.assertIn(needed,source)
        self.assertNotIn("sin.sin_family != AF_INET) return 0",source)   # the old IPv4-only early return
        self.assertEqual(kernel.BYPASS_MODES,("v4mapped","mptcp","fastopen"))
        for mode in kernel.BYPASS_MODES:self.assertIn('mode=="'+mode+'"',kernel.PROBE)
        compile(kernel.PROBE,"probe","exec")

    def test_qualification_policy_is_still_active_after_slow_probes(self):
        # VM 7 Dec 2026, kernel 6.8.0-155: "Actual scoped kernel denial not observed" although
        # the program denied every path when loaded by hand. The 10 s test policy was dated before
        # the four baseline probes, so on a slow freshly booted VM it expired before install.
        import errno
        from unittest.mock import patch
        from security import kernel as kernel_module
        clock=[0]
        installed=[]
        class FakeSocket:
            ports=iter(range(40000,40100))
            def __init__(self,*args):self.port=None
            def bind(self,address):self.port=address[1] or next(FakeSocket.ports)
            def listen(self,backlog):pass
            def getsockname(self):return ("127.0.0.1",self.port)
            def close(self):pass
        k=object.__new__(kernel_module.Kernel)
        k.owner_uid,k.digest,k.boot,k.store=1000,"program","boot",Mock()
        k.now=lambda:clock[0]
        k.install=lambda policy:installed.append(dict(policy))
        k.remove=lambda policy:installed.clear()
        k.count=lambda policy:clock[0]                              # rises after each probe below
        def probe(uid,address,port,protocol="tcp"):
            clock[0]+=3_000_000_000                                 # a slow VM: 3 s per probe process
            for policy in installed:
                if (uid,address,port)==(policy["uid"],policy["address"],policy["port"]) and protocol!="udp" and clock[0]<policy["expires_ns"]:
                    return errno.EPERM
            return 0
        k.probe=probe
        with patch("security.kernel.socket.socket",FakeSocket),patch("security.kernel.time.sleep"):
            result=k.qualify()
        self.assertTrue(result["passed"])
        self.assertEqual(result["cases"][:4],["deny","deny-v4mapped","deny-mptcp","deny-fastopen"])
        self.assertFalse(installed)                                 # the test policy is removed

    @unittest.skipUnless(__import__("sys").platform.startswith("linux"),"Linux socket paths")
    def test_qualification_probe_connects_on_every_path_without_a_policy(self):
        # VM 7 Dec 2026, kernel 6.8.0-155: the fastopen baseline returned EINPROGRESS (115)
        # because the probe's socket timeout makes sendto(MSG_FASTOPEN) non-blocking, so
        # qualification failed before installing anything. Unblocked, every path must connect.
        import socket,subprocess,sys
        from security import kernel
        server=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.addCleanup(server.close)
        server.bind(("127.0.0.1",0));server.listen(64)
        port=server.getsockname()[1]
        for mode in ("tcp",*kernel.BYPASS_MODES):
            run=subprocess.run([sys.executable,"-I","-c",kernel.PROBE,"127.0.0.1",str(port),mode],capture_output=True,text=True,timeout=10)
            self.assertEqual(run.returncode,0,run.stderr)
            self.assertIn(json.loads(run.stdout)["errno"],(0,"unsupported"),mode)
        closed=socket.socket(socket.AF_INET,socket.SOCK_STREAM);closed.bind(("127.0.0.1",0))
        free=closed.getsockname()[1];closed.close()
        run=subprocess.run([sys.executable,"-I","-c",kernel.PROBE,"127.0.0.1",str(free),"fastopen"],capture_output=True,text=True,timeout=10)
        self.assertNotIn(json.loads(run.stdout)["errno"],(0,"unsupported"))   # a refused fast-open is still a failure

    def test_response_worker_handles_bursts_and_only_writes_changes(self):
        # Analysis 6 Dec 2026: only 8 incidents were read and every one with a job was rewritten
        # each second, so a burst of more than 8 left the older ones without any response.
        incidents=MemoryStore();incidents.close=lambda:None
        writes=[];put=incidents.put
        for n in range(12):
            event=dict(self.event,id=str(uuid4()))
            put("incident",event["id"],{"id":event["id"],"evidence":event,"response":"none"})
        def counting(kind,key,value,**kw):
            writes.append(key);return put(kind,key,value,**kw)
        incidents.put=counting
        jobs=Mock();jobs.store=MemoryStore()
        counter=iter(range(100))
        def propose(incident,**options):                            # model=False once the tick's model call is used
            key="job"+str(next(counter))
            jobs.store.put("job",key,{"state":"dispatching","request":{"parameters":{"policy_id":"p"}}})
            return {"id":key,"digest":"d"}
        responses=Mock();responses.jobs=jobs;responses.propose.side_effect=propose
        client=Mock();client.call.return_value={"auto_enabled":True,"qualified":True,"policies":[]}
        worker=ResponseWorker(lambda:incidents,responses,client);worker.tick()
        self.assertEqual(responses.propose.call_count,12)
        self.assertTrue(all(row["response"]=="proposed" for row in incidents.list("incident",100)))
        writes.clear();worker.tick()
        self.assertEqual(writes,[])                                 # jobs still running: nothing rewritten
        jobs.store.put("job","job0",{"state":"succeeded","result":{"verified":True},"request":{"parameters":{"policy_id":"p0"}}})
        worker.tick()
        self.assertEqual(len(writes),1)
        contained=[row for row in incidents.list("incident",100) if row["response"]=="verified_scoped_containment"]
        self.assertEqual(len(contained),1)
        writes.clear();worker.tick();self.assertEqual(writes,[])    # finished incidents are not rewritten

    def test_automatic_response_jobs_never_fall_back_to_an_interactive_prompt(self):
        # Analysis 6 Dec 2026: when root refused the automatic path, the broker fell back to polkit,
        # which could pop an unexpected password/face prompt and hold the job worker for 120 s.
        audit=MemoryAudit();auth=Mock();auth.authorize.return_value=True
        broker=Broker(1000,["linxai-lab"],LedgerDouble(),audit,system_factory=lambda peer:SystemDouble(peer),authorizer_factory=lambda system:auth)
        request={"action":"response.network.block","parameters":self.params}
        refused=Mock();refused.return_value.call.side_effect=PermissionError("automatic disabled")
        with patch("security.policy_daemon.PolicyClient",refused):
            result=broker.handle(PeerDouble(),{"version":1,"request_id":str(uuid4()),"request":request,"interactive":False})
            self.assertEqual(result["status"],"authorization_denied",result)
            self.assertFalse(result["executed"])
            # The flag can only restrict: interactive=True or any other value is not a valid envelope.
            for value in (True,0,None,"false"):
                result=broker.handle(PeerDouble(),{"version":1,"request_id":str(uuid4()),"request":request,"interactive":value})
                self.assertNotEqual(result["status"],"succeeded",value)
        auth.authorize.assert_not_called()

    def test_response_jobs_are_marked_non_interactive_and_dispatched_that_way(self):
        from operations.jobs import Jobs
        broker=Mock();registry=ActionRegistry(actor_uid=1000)
        jobs=Jobs(MemoryStore(),registry,1000,lambda event:None,broker)
        auto=jobs.preview({"action":"response.network.block","parameters":self.params},interactive=False)
        manual=jobs.preview({"action":"response.network.block","parameters":dict(self.params,policy_id=str(uuid4()))})
        self.assertIs(auto["interactive"],False);self.assertNotIn("interactive",manual)
        for row in (auto,manual):jobs.confirm(row["id"],row["digest"]);jobs.process(row["id"])
        self.assertEqual(broker.run.call_args_list[0].kwargs,{"operation_id":auto["id"],"interactive":False})
        self.assertEqual(broker.run.call_args_list[1].kwargs,{"operation_id":manual["id"]})

    def test_existing_service_lifecycle_executes_exact_response_and_correlates(self):
        outer=self
        class PolicySystem(SystemDouble):
            def check(self,op_id,required,identity):
                if required.identifier=="response_owner_scope":
                    args=dict(required.arguments);payload=json.loads(args["parameters"])
                    value=outer.authority.preview(identity.uid,payload["parameters"])
                    return Observation(op_id,required,True,"root scope",json.dumps(value,sort_keys=True))
                return super().check(op_id,required,identity)
            def execute(self,op_id,prepared,identity):
                payload=json.loads(prepared.stdin)
                outer.assertEqual(payload["operation_id"],op_id)
                value=outer.authority.apply(payload["actor_uid"],payload["parameters"],op_id)
                self.calls.append((op_id,prepared))
                return Execution(op_id,prepared.argv,0,stdout=json.dumps(value))
            def verify(self,op_id,required,prepared,execution,identity):
                ok=outer.authority.verify(prepared.parameters.policy_id)["verified"] if required.identifier=="response_policy_verified" else True
                return Observation(op_id,required,ok,"scoped verification")
        peer=PeerDouble();system=PolicySystem(peer);audit=MemoryAudit();auth=Mock();auth.authorize.return_value=True
        broker=Broker(1000,["linxai-lab"],LedgerDouble(),audit,system_factory=lambda peer:system,authorizer_factory=lambda system:auth)
        request={"action":"response.network.block","parameters":self.params};op=str(uuid4())
        result=broker.handle(peer,{"version":1,"request_id":op,"request":request})
        self.assertEqual(result["status"],"succeeded",result)
        self.assertEqual(self.store.get("policy",self.params["policy_id"])["operation_id"],op)
        self.assertTrue(all(row["operation_id"]==op for row in audit.records))

    def test_block_target_always_comes_from_evidence_never_the_model(self):
        # QA 13 Nov 2026: containment no longer depends on the model. A changed target, an
        # authority claim, a malformed answer or a slow/absent model all yield the EVIDENCE
        # target with the default duration; only a well-formed matching answer sets duration.
        from security.response import DEFAULT_DURATION
        model=Mock();jobs=Mock();registry=ActionRegistry(actor_uid=1000)
        jobs.preview.side_effect=lambda request,text="",interactive=True:{"request":request,"text":text,"interactive":interactive}
        incident={"id":self.event["id"],"evidence":self.event}
        responses=Responses(registry,jobs,model)
        target=self.event["target"]
        for answer in ({"action":"response.network.block","address":"127.0.0.2","port":4444,"duration":60},
                       {"action":"response.network.block","address":"127.0.0.1","port":4444,"duration":60,"authenticated":True},
                       "not json", TimeoutError("cold model")):
            model.generate_response.side_effect=answer if isinstance(answer,Exception) else None
            model.generate_response.return_value=answer
            params=responses.propose(incident)["request"]["parameters"]
            self.assertEqual({"address":params["address"],"port":params["port"]},target,answer)
            self.assertEqual(params["duration"],DEFAULT_DURATION,answer)
        model.generate_response.side_effect=None
        model.generate_response.return_value={"action":"response.network.block",**target,"duration":45}
        preview=responses.propose(incident)
        self.assertEqual(preview["request"]["parameters"]["duration"],45)
        self.assertIn("duration from local model",preview["text"])
        self.assertEqual(model.generate_response.call_args.kwargs["timeout"],10)     # bounded model budget
        # The automatic path stays restriction-only; the owner's manual preview may prompt.
        self.assertFalse(preview["interactive"])
        self.assertTrue(responses.propose(incident,interactive=True)["interactive"])
        # Without any model at all, containment still proceeds from the evidence.
        from security.response import block_request
        self.assertEqual(block_request(self.event,None)[0]["parameters"]["port"],target["port"])

    def test_known_policy_recurrence_does_not_call_model(self):
        policy=self.authority.apply(1000,self.params,str(uuid4()));self.authority.verify(policy["id"])
        incidents=MemoryStore();incident={"id":self.event["id"],"evidence":self.event,"response":"none"}
        incidents.put("incident",incident["id"],incident)
        incidents.close=lambda:None
        responses=Mock();client=Mock()
        client.call.return_value={"auto_enabled":True,"qualified":True,"policies":[self.store.get("policy",policy["id"])]}
        worker=ResponseWorker(lambda:incidents,responses,client);worker.tick()
        responses.propose.assert_not_called()
        self.assertEqual(incidents.get("incident",incident["id"])["response"],"covered_by_validated_policy")
