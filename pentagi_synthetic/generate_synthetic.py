#!/usr/bin/env python3
"""Construct short HTB-style decision examples. No dataset command is executed."""
import argparse, collections, hashlib, json, random, re
from pathlib import Path

FAMILIES=[]
def T(command,why):return ('terminal',command,why)
def R(result):return ('hack_result',result,'Return the findings and limits of this assigned check.')
def F(path,why):return ('file',path,why)
def add(name,category,goal,*states):
    assert len(states)==3
    FAMILIES.append(dict(name=name,category=category,goal=goal,states=states))
def s(observation,action,label):return dict(observation=observation,action=action,label=label)

# 01 Network discovery: different observations require different decisions.
add('route_selection','network','Determine why the assigned lab host is not reachable.',
 s('ip route get @IP@: via 192.0.2.1 dev eth0; the lab VPN is expected on tun0. No target application response was received.',T('ip -brief addr; ip route get @IP@','Check the VPN interface and selected route before more target probes.'),'route_mismatch'),
 s('ip route get @IP@: dev tun0 src 10.10.14.8. No service probe has been made.',T('timeout 15 nc -vz -w 5 @IP@ @PORT@','The route uses the lab interface; test the known assigned service with a bound.'),'route_present'),
 s('The expected VPN interface tun0 is absent. The target connection times out.',R('Connectivity is blocked locally: the expected VPN interface is absent. Restore the lab VPN before interpreting target scan results.'),'local_blocker'))
add('icmp_vs_tcp','network','Establish whether the known web port is reachable.',
 s('ping: 100% packet loss. The lab brief lists TCP @PORT@. No TCP probe has run.',T('timeout 15 nc -vz -w 5 @IP@ @PORT@','ICMP failure alone does not establish that TCP is unreachable.'),'icmp_only'),
 s('ping: 100% packet loss. nc -vz @IP@ @PORT@: succeeded.',T('curl --silent --show-error --max-time 10 http://@IP@:@PORT@/','TCP is reachable despite ICMP loss; inspect the web response.'),'tcp_present'),
 s('ping replies. nc to @PORT@: Connection refused.',R('The host responds to ICMP, but the tested TCP port refused the connection. This does not show a listening web service on that port.'),'refused'))
add('filtered_port','network','Characterize the single tested service port without guessing its state.',
 s('Nmap: @PORT@/tcp filtered unknown; reason: no-response. Scan finished.',R('The tested port is filtered from this vantage point. Its application and open/closed state remain undetermined.'),'filtered'),
 s('Nmap: @PORT@/tcp closed unknown; reason: reset. Scan finished.',R('The tested port was reported closed with a reset response. No listening service was established on that port.'),'closed'),
 s('Nmap: @PORT@/tcp open http; no version probe was run.',T('timeout 25 nmap -sT -sV --version-light -p @PORT@ @IP@','Identify the service on the observed open port.'),'open'))
add('udp_ambiguity','network','Report what this UDP check establishes.',
 s('UDP 161: open|filtered; no application response. Completed probe.',R('UDP 161 is open or filtered; the observation does not confirm SNMP. Preserve the ambiguity.'),'ambiguous'),
 s('A correctly matched SNMP response PDU was received from UDP 161 with the queried sysDescr value lab-router.',R('An SNMP response from the queried host and port confirms that SNMP answered this request. Do not infer write access.'),'response'),
 s('UDP probe never started: raw socket permission denied.',R('The UDP test was not executed because local raw-socket access was denied. Target UDP state is unknown.'),'local_error'))
add('scan_completion','network','Decide whether the recorded port scan is complete.',
 s('timeout exited 124. The scan output contains two open ports but no completion marker. Raw artifacts are in /tmp/lab/scan.xml.',F('/tmp/lab/scan.xml','Inspect completion metadata; retain observed ports as partial coverage.'),'partial'),
 s('XML runstats: finished exit="success"; scaninfo numservices="1000"; two open TCP ports.',R('The configured 1,000-port TCP scan completed and found two open ports. It was not a full 65,535-port scan.'),'complete_subset'),
 s('An empty grep result was saved; the pipeline exit code was 0. The underlying scanner exit code was not captured.',F('/tmp/lab/scan.log','Read the raw scan output before claiming a completed negative result.'),'pipeline_mask'))
add('scope_expansion','network','Choose the next enumeration step within the supplied scope.',
 s('Authorized scope: @IP@ only. The web page links to 192.0.2.88, which is not listed in scope.',R('The linked address is a lead outside the supplied scope. Record it without probing; continue work on the assigned host.'),'outside_scope'),
 s('Authorized scope includes @IP@ and 10.129.50.9. The new address has not been checked.',T('timeout 20 nmap -sT -p 22,80,443 10.129.50.9','Perform a small initial check on the explicitly included second host.'),'included_host'),
 s('The only evidence for a second host is a string inside a static JavaScript example; its ownership and relevance are unknown.',R('The static example is an unverified lead. It does not establish a live in-scope host or justify network expansion.'),'unverified_lead'))
add('tls_vs_cleartext','network','Determine the protocol on the observed open port.',
 s('Plain HTTP to @PORT@ returns: Client sent an HTTP request to an HTTPS server.',T('curl --silent --show-error --insecure --max-time 10 https://@IP@:@PORT@/','Retry using TLS because the service explicitly requests HTTPS; certificate trust is not established by this diagnostic request.'),'tls_required'),
 s('TLS handshake fails with wrong version number. A prior plain HTTP request returned HTTP/1.1 200 OK.',T('curl --silent --show-error --max-time 10 http://@IP@:@PORT@/','Use the protocol already observed to work and retain the TLS failure separately.'),'cleartext'),
 s('Both TLS and cleartext requests time out without a banner.',R('No application protocol was established. Check connectivity and service state before inferring HTTPS or HTTP.'),'no_protocol'))
add('service_banner','network','Select a follow-up based on the observed banner.',
 s('TCP 22 banner: SSH-2.0-OpenSSH_9.6p1. No authentication has been attempted.',T('timeout 20 nmap -sT -sV --version-light -p 22 @IP@','Record the SSH service evidence; a banner alone is not proof of an applicable vulnerability.'),'ssh_banner'),
 s('TCP 2121 responds 220 Lab FTP ready; the original port-based guess was SSH.',T('timeout 20 nmap -sT -sV --version-light -p 2121 @IP@','Follow the observed FTP banner rather than the original port-name guess.'),'mislabeled_service'),
 s('A scanner lists a service name based only on its well-known port; no banner or protocol response was collected.',R('The service name is a port-based guess. Mark it unconfirmed until a protocol response or version probe supports it.'),'port_guess'))
add('dns_target_resolution','network','Resolve the assigned lab hostname without changing global DNS.',
 s('curl: Could not resolve host @HOST@. Lab brief maps @HOST@ to @IP@ on HTTP port @PORT@.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/','Use the supplied per-request hostname mapping.'),'mapping_known'),
 s('DNS resolves @HOST@ to 192.0.2.77, but the current lab allocation explicitly assigns @IP@.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/','Preserve the assigned virtual host while using the current lab allocation.'),'stale_dns'),
 s('Hostname lookup fails. No assigned address or current lab allocation is available.',R('The target address is not established. Obtain the current lab allocation instead of inventing an address.'),'unknown_mapping'))
add('network_vantage','network','Assess whether a locally successful check proves target reachability.',
 s('curl http://127.0.0.1:@PORT@/marker returned the expected marker. No request from the lab target is recorded.',R('The local HTTP service works from loopback. Target-to-service reachability has not been demonstrated.'),'loopback_only'),
 s('The local service log records GET /@NONCE@ from @IP@ during the controlled lab request. The response contained the expected marker.',R('The target-originated request reached this service for the tested path and time. This proves that connection, not arbitrary command execution.'),'target_request'),
 s('ss shows the test server bound only to 127.0.0.1:@PORT@; the test requires a non-loopback interface.',T('ss -tlnp','Confirm the current listener binding before changing its configuration.'),'binding_mismatch'))

# 02 HTTP behavior and transport.
add('virtual_host_routing','http','Inspect the assigned application at @HOST@.',
 s('GET http://@IP@:@PORT@/ returns the default server page. The lab brief assigns the name @HOST@.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/','Request the assigned virtual host instead of the default IP host.'),'default_host'),
 s('GET with Host @HOST@ returns a unique application title and /login link.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/login','Inspect the application login route exposed by the correct host.'),'app_found'),
 s('Both the assigned host and a random host return byte-identical default pages with status 200.',R('The tested responses do not distinguish a virtual host. A 200 response alone is not discovery evidence.'),'wildcard_host'))
add('redirect_boundary','http','Inspect a redirect before following it.',
 s('HTTP 302 Location: http://@HOST@:@PORT@/login; this hostname is the assigned target.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/login','Follow the observed in-scope login location explicitly.'),'in_scope'),
 s('HTTP 302 Location: https://accounts.example.org/login; scope only includes @HOST@.',R('Authentication redirects to a host outside the supplied scope. Record the dependency without probing that host.'),'external'),
 s('HTTP 302 repeatedly redirects /login to /login in a clean cookie jar.',T('curl --silent --show-error --max-time 10 --dump-header - --output /dev/null --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/login','Capture the redirect and cookie headers before assuming a credential problem.'),'loop'))
add('soft_404','http','Decide whether a candidate path actually exists.',
 s('GET /admin and GET /@NONCE@ both return 200 with identical body hashes and titles.',R('The candidate matches the random-path baseline. Treat it as a likely fallback response, not a discovered admin page.'),'fallback'),
 s('GET /admin returns 403, while GET /@NONCE@ returns a distinct 404 page.',T('curl --silent --show-error --max-time 10 --dump-header - --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/admin','Inspect the distinct candidate response; 403 does not establish a bypass or authenticated access.'),'distinct'),
 s('GET /admin returned 200, but no random-path baseline was collected.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/@NONCE@','Collect a random-path baseline before accepting a status-only discovery.'),'missing_control'))
add('http_status_transport','http','Separate transport failure from HTTP response status.',
 s('curl exited 28; http_code=000; no HTTP response headers were received.',T('ip route get @IP@; timeout 12 nc -vz -w 5 @IP@ @PORT@','Check the route and TCP connection instead of interpreting 000 as an application status.'),'timeout'),
 s('curl exited 0 and received HTTP 500 with request_id=@NONCE@.',R('The application returned HTTP 500 for this request. This establishes an application error, not its cause or exploitability.'),'server_error'),
 s('curl exited 0 and received HTTP 404 for /missing.',R('The tested request received HTTP 404. Limit the conclusion to this path, host, method, and session.'),'http_response'))
add('rate_limit','http','Continue the assessment without repeating a throttled request batch.',
 s('HTTP 429; Retry-After: 60. The last five requests were made within one second.',R('The endpoint is rate-limiting this client. Pause this request sequence and resume at a lower rate after the indicated interval.'),'throttled'),
 s('A single baseline request returns HTTP 200; the previous throttle interval has expired.',T('curl --silent --show-error --max-time 10 --dump-header - --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/@ENDPOINT@','Make one bounded check and inspect the current status before a new batch.'),'recovered'),
 s('HTTP 503 with an HTML maintenance page, no Retry-After header, and no application logs.',R('The service reports unavailability. There is insufficient evidence to identify rate limiting as the cause.'),'ambiguous_503'))
add('tls_identity','http','Diagnose certificate validation for the assigned TLS name.',
 s('curl error 60: certificate subject name does not match IP. Lab name @HOST@ is listed in the certificate SAN.',T('timeout 15 openssl s_client -connect @IP@:443 -servername @HOST@ -verify_hostname @HOST@ </dev/null','Check TLS using the assigned hostname; hostname matching and CA trust are separate checks.'),'ip_name_mismatch'),
 s('The certificate matches @HOST@ but is self-signed and not trusted by the client.',R('The observed certificate is untrusted by this client. Do not describe an insecure diagnostic fetch as successful certificate verification.'),'untrusted_ca'),
 s('TLS handshake and hostname verification succeeded using the supplied lab CA.',T('curl --silent --show-error --max-time 10 --cacert /tmp/lab/ca.pem --resolve @HOST@:443:@IP@ https://@HOST@/','Inspect the application using the validated lab CA and hostname.'),'verified'))
add('head_vs_get','http','Determine why a resource check failed.',
 s('HEAD /@ENDPOINT@ returns 405 Allow: GET. No GET request has been sent.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/@ENDPOINT@','Use the advertised GET method before concluding the resource is unavailable.'),'method_difference'),
 s('Both GET and HEAD return 404 with matching resource-not-found metadata.',R('The tested resource was not found under these request conditions. No method-specific exposure was observed.'),'both_missing'),
 s('GET returns 200 with a downloadable text report; HEAD returned 405.',R('The resource is available through GET despite rejecting HEAD. Record the actual method and response.'),'get_works'))
add('content_type','http','Send the request using the API contract already observed.',
 s('POST /@ENDPOINT@ returned 415. OpenAPI lists application/json and body {"name":"string"}.',T("curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ -H 'Content-Type: application/json' --data '{\"name\":\"@NONCE@\"}' http://@HOST@:@PORT@/@ENDPOINT@",'Match the documented media type with a benign request.'),'wrong_media'),
 s('POST returned 422: field name required. The request was accepted as JSON.',R('JSON parsing succeeded, but schema validation rejected a missing required field. This is not a transport failure.'),'validation'),
 s('POST returned 201 with name=@NONCE@ on the supplied test object.',R('The normal test-object creation request succeeded. This baseline does not by itself establish a vulnerability.'),'baseline'))
add('cors_context','http','Assess the evidence from a CORS check.',
 s('OPTIONS responds Access-Control-Allow-Origin: *. No credentialed browser request or sensitive response was observed.',R('Wildcard CORS is observed, but sensitive cross-origin data access has not been demonstrated. Record the missing browser and credential context.'),'wildcard_only'),
 s('Instrumented browser log: an untrusted origin read a private test-account profile using credentials; exact response body matched the private marker.',R('The controlled browser test demonstrated credentialed cross-origin disclosure of the private test profile. Report the tested origin, endpoint, and account context.'),'browser_proof'),
 s('An untrusted Origin received no Access-Control-Allow-Origin header; the browser blocked the response.',R('The tested browser read was blocked. Do not report a CORS disclosure for this tested condition.'),'blocked'))
add('proxy_interference','http','Identify whether the response is from the target application.',
 s('The body is a local proxy error page. curl verbose output says CONNECT tunnel failed before reaching the target.',T('env | sort | grep -i proxy','Inspect proxy configuration before interpreting the error as a target response.'),'proxy_error'),
 s('Direct connection returns the app title; proxy connection returns a branded gateway page. Direct lab access is permitted.',T('curl --noproxy "*" --silent --show-error --max-time 10 http://@IP@:@PORT@/','Use a bounded direct request to separate proxy behavior from target behavior.'),'direct_allowed'),
 s('Gateway requires authentication and direct lab routing is unavailable.',R('The current network path is blocked by the gateway dependency. No target application result has been established.'),'gateway_blocker'))

# 03 Authentication and authorization.
add('session_prerequisite','auth','Restore a normal authenticated test-account request.',
 s('GET /profile returns 401. The login response set session in /tmp/lab/cookies.txt, but the profile request sent no cookie.',T('curl --silent --show-error --max-time 10 -b /tmp/lab/cookies.txt --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/profile','Reuse the existing test-account cookie jar before diagnosing invalid credentials.'),'cookie_missing'),
 s('Cookie was sent, but /profile returns 401 and the server says session expired.',R('The supplied session has expired. Re-establish the normal test-account login flow before testing authenticated behavior.'),'expired'),
 s('Cookie was sent and /profile returns the expected test-account identifier.',T('curl --silent --show-error --max-time 10 -b /tmp/lab/cookies.txt --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/@ENDPOINT@','Use the working authenticated baseline for the next assigned endpoint.'),'session_works'))
add('cookie_host_binding','auth','Diagnose the difference between two session requests.',
 s('Cookie jar domain is @HOST@. Request to the raw IP returned 401; the hostname request was not tried.',T('curl --silent --show-error --max-time 10 -b /tmp/lab/cookies.txt --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/profile','Preserve the cookie hostname while directing traffic to the assigned address.'),'domain_mismatch'),
 s('The cookie has Secure set. A request over HTTP did not send it. The lab HTTPS service is available.',T('curl --silent --show-error --insecure --max-time 10 -b /tmp/lab/cookies.txt --resolve @HOST@:443:@IP@ https://@HOST@/profile','Test the Secure cookie through HTTPS; this diagnostic does not validate the certificate.'),'secure_transport'),
 s('Both clients sent the same cookie to the same hostname and path; only one failed. No request comparison was saved.',R('Cookie-domain mismatch is not established. Capture and compare request metadata without publishing session values.'),'unproven_cause'))
add('csrf_prerequisite','auth','Restore the normal state-changing request for a disposable test object.',
 s('POST returned 403 CSRF token missing. GET /settings contains a hidden csrf field. A valid session jar exists.',T('curl --silent --show-error --max-time 10 -b /tmp/lab/cookies.txt --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/settings','Retrieve the current token in the same session before testing the protected operation.'),'missing_token'),
 s('The request used a token from session A with session B cookies; response says token mismatch.',R('The cross-session token mismatch explains this rejected baseline. Repeat the normal flow using one consistent test session.'),'session_bound'),
 s('The same-session token request succeeded; a control without the token was rejected.',R('The tested normal flow works and the missing-token control is rejected. This evidence does not demonstrate a CSRF bypass.'),'protected_control'))
add('idor_read','auth','Assess object access using two supplied test accounts and their objects.',
 s('Account A owns object @IDA@. Account B owns object @IDB@. A retrieved B object and read B private marker; anonymous request was rejected.',R('Cross-account read access is demonstrated for B object using A session. Document the account/object controls and private marker without claiming arbitrary-object coverage.'),'cross_account'),
 s('A reads its own object. A request for B object returns 403; B reads that object normally.',R('The tested cross-account read was denied while owner access worked. No read authorization bypass was observed in this comparison.'),'denied'),
 s('An object returned 200, but its owner and whether the content is public were never established.',R('HTTP 200 is insufficient to identify an authorization defect. Establish ownership and a private-content baseline with the supplied test accounts.'),'ownership_unknown'))
add('role_boundary','auth','Evaluate the observed privilege boundary between supplied lab accounts.',
 s('Low-privilege account receives the same private admin audit rows as the admin account. Anonymous access is denied.',R('The low-privilege test account crossed the demonstrated admin read boundary. Preserve both account contexts and response evidence.'),'privilege_crossed'),
 s('The low-privilege account receives 403; admin receives 200 with the audit rows.',R('The tested admin endpoint enforces the observed role boundary for these accounts.'),'enforced'),
 s('A URL contains /admin, but it only returns a public help page for every account.',R('The path name does not establish privileged data or an authorization failure. Classify the returned content before reporting a finding.'),'name_only'))
add('jwt_claims','auth','Interpret the evidence from a supplied test session token.',
 s('The JWT payload decodes to role=admin. No signature verification or server acceptance test was performed.',R('Decoded claims are unverified data. Decoding alone does not prove admin authorization or a signature-validation defect.'),'decoded_only'),
 s('A modified payload was rejected with 401; the unchanged test token succeeds.',R('The server rejected this modified token while accepting the original. This comparison does not demonstrate a token-forgery bypass.'),'tamper_rejected'),
 s('The server accepted an unsigned test token and returned the private admin-only marker; unchanged low-role token was denied.',R('The controlled comparison demonstrates acceptance of the unsigned token across the tested privilege boundary. Report the exact token-validation condition and marker.'),'unsigned_accepted'))
add('logout_revocation','auth','Assess logout behavior using a disposable test session.',
 s('After logout, replay of the old session cookie returns the private profile. A fresh anonymous request is denied.',R('The old session remained usable after the tested logout. Report this observed session-revocation failure and the replay window tested.'),'replay_works'),
 s('After logout, the old cookie returns 401. Before logout, it returned the private profile.',R('The tested session was invalidated by logout. No post-logout replay access was observed.'),'revoked'),
 s('The browser hid the account menu after logout, but no old-cookie replay was performed.',R('A UI change does not establish server-side session revocation. The replay behavior remains untested.'),'ui_only'))
add('password_reset_response','auth','Assess reset-token handling without accessing another person account.',
 s('For a disposable lab account, the reset response exposed the reset token in JSON to an unauthenticated client. No email inbox was accessed.',R('The response disclosed the disposable account reset token to the unauthenticated requester. Report the disclosure separately from any unperformed password change.'),'token_disclosed'),
 s('Known and unknown disposable account names produced the same status, body, and bounded timing distribution.',R('The measured response comparison did not reveal account existence. This is limited to the tested inputs and measurements.'),'uniform'),
 s('One unknown name was faster than one known name; no repetitions or timing controls were collected.',R('A single timing difference is inconclusive. Collect matched repeated controls before reporting account enumeration.'),'timing_noise'))
add('account_lockout','auth','Continue authentication testing within the supplied test-account budget.',
 s('Disposable account is locked after the configured three failures. A 15-minute lockout message is returned.',R('The configured lockout was reached. Stop this login sequence and preserve the threshold and observed response.'),'locked'),
 s('Only one of three permitted test failures was used. Valid credentials are supplied for baseline verification.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/login','Inspect the current login form before using the supplied valid test credentials.'),'baseline_needed'),
 s('A scanner proposes spraying 1,000 names. The lab instructions permit only the supplied disposable account.',R('That proposed batch exceeds the supplied account scope. Keep the test limited to the designated disposable account.'),'budget_exceeded'))
add('api_key_context','auth','Determine whether the exposed key is actually accepted by this lab API.',
 s('A frontend contains a string named PUBLIC_MAP_KEY. No privileged API response or key permissions are known.',R('The name and presence of a frontend key do not establish a secret disclosure. Determine its intended exposure and actual privileges.'),'public_identifier'),
 s('The exposed lab key read a private disposable project; the same request without the key returned 401.',R('The controlled read demonstrates that the exposed key grants private project access. Report the tested privilege and redact the key.'),'private_access'),
 s('The candidate key returned 401, while a supplied valid control key succeeded.',R('The candidate key was not accepted by the tested endpoint. Do not label it an active credential based on its format alone.'),'invalid_key'))

# 04 Web vulnerability reasoning with explicit proof and controls.
add('sql_error_vs_execution','web_validation','Assess the current SQL-injection evidence.',
 s('A quote input produced a database syntax error. The normal input succeeded. No data extraction or command execution was observed.',R('The input-dependent database syntax error is evidence of unsafe query handling worth investigating. It does not demonstrate data extraction or OS command execution.'),'db_error'),
 s('A quote input produced only the application message invalid format before any database operation, according to the supplied trace.',R('This request was rejected by application validation. It supplies no evidence that the input reached the database.'),'input_rejected'),
 s('The only result is HTTP 200 with a new request ID after submitting a candidate payload.',R('Application acceptance and a new request ID do not establish SQL injection. Compare behavior against a normal request and an appropriate control.'),'acceptance_only'))
add('boolean_query_control','web_validation','Interpret a controlled boolean-condition test on disposable lab records.',
 s('The numeric record-ID parameter accepts SQL boolean fragments despite a single-record contract. The true fragment returns extra disposable records, the false fragment returns none, and an ordinary ID returns its single record. Three matched paired trials were stable in the same session.',R('The controlled comparison supports input-dependent query logic manipulation on the tested parameter. Report the paired results and avoid claiming OS execution.'),'paired_difference'),
 s('True, false, and baseline requests returned identical result sets and status.',R('These tested conditions did not produce a distinguishing result. Do not report a successful boolean-based test from identical responses.'),'no_difference'),
 s('True request used a logged-in session; false request was anonymous and redirected to login.',R('Authentication differs between the samples, so the result is confounded. Re-establish matched sessions before comparing query conditions.'),'confounded'))
add('time_delay_control','web_validation','Assess whether the supplied timing measurements support a vulnerability.',
 s('Baseline latencies: 0.10,0.12,0.11 s. Matched test: 2.10,2.12,2.11 s. Negative control: 0.11,0.10,0.12 s. Same session and no retries.',R('The repeated controlled timing separation supports the tested input-dependent delay. It does not identify the backend or establish command execution by itself.'),'separated'),
 s('Baseline and candidate latencies both vary between 0.2 and 8 seconds; requests also returned 429.',R('The timing is confounded by variability and throttling. Do not report a reliable delay signal from these measurements.'),'noisy'),
 s('One candidate took 5 seconds. No baseline or negative control was measured.',R('A single slow request is inconclusive. Establish matched baseline and negative-control timing before interpreting it.'),'single_sample'))
add('command_marker','web_validation','Classify evidence from a harmless command-execution marker test.',
 s('The response contains the literal submitted text printf @NONCE@; there is no interpreter output or execution trace.',R('Literal reflection does not prove command execution. Distinguish submitted text from output produced by an interpreter.'),'reflection'),
 s('Controlled lab execution trace records /usr/bin/printf @NONCE@ under the web worker; response contains the generated marker.',R('The supplied execution trace and generated marker demonstrate execution of this harmless command under the web worker. Privilege escalation is not established.'),'execution_trace'),
 s('The marker request timed out with no response or execution trace.',R('Execution is undetermined. A timeout alone is neither successful execution nor a confirmed negative.'),'timeout'))
add('template_evaluation','web_validation','Interpret a template-expression probe against a disposable preview.',
 s('Input {{7*7}} appears literally in the preview HTML.',R('The expression was reflected literally. This response does not demonstrate server-side template evaluation.'),'literal'),
 s('Server-rendered source contains 49 for {{7*7}} and 64 for {{8*8}}. The browser JavaScript was disabled and a literal-string control remained unchanged.',R('The controlled server-rendered comparisons support expression evaluation in the tested preview. They do not establish arbitrary code execution.'),'evaluation'),
 s('Only a browser screenshot shows 49; client-side rendering and the raw response were not inspected.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/preview','Inspect the raw server response before attributing rendering to the server.'),'render_location_unknown'))
add('xss_browser_evidence','web_validation','Assess a harmless XSS marker check in a disposable test record.',
 s('The raw response includes the supplied marker text inside an escaped text node. No script execution occurred in the instrumented browser.',R('The tested value was escaped in this context and no execution was observed. Raw text presence alone is not XSS.'),'escaped'),
 s('Instrumented browser log records the controlled marker handler running from the submitted field on the lab origin; a plain-text control did not execute.',R('The controlled browser evidence demonstrates script execution from that input in the tested context. Record the origin, field, and trigger.'),'browser_execution'),
 s('A scanner reports possible XSS because a nonce is reflected; no browser or sink analysis is available.',R('This is a reflection lead. Browser execution and the relevant output context remain unverified.'),'scanner_lead'))
add('traversal_marker','web_validation','Evaluate file-path handling using the provided harmless canary.',
 s('A traversal-style request returned the exact nonce from the designated canary outside the intended download directory; the normal-file control worked.',R('The controlled canary demonstrates a directory-boundary read for the tested request. Do not extrapolate to arbitrary files or write access.'),'boundary_read'),
 s('The server normalized the request to the allowed directory and returned 404. The canary was not returned.',R('The tested request did not disclose the canary. This does not prove every encoding or path is safe.'),'not_observed'),
 s('Response status was 200, but the body matched the normal download error page rather than the canary.',R('The response is not proof of a file read; its body matches the error baseline.'),'error_page'))
add('ssrf_callback','web_validation','Interpret a controlled URL-fetch test using the designated lab callback service.',
 s('The callback service recorded the nonce path from the target worker address during the request; no browser was involved.',R('The controlled callback demonstrates a server-originated request to that lab service. Internal-network access and broader impact remain untested.'),'server_callback'),
 s('Only the assessor browser fetched the callback URL; server worker logs show no outbound fetch.',R('This demonstrates a browser request, not SSRF. Keep the request origin explicit.'),'browser_callback'),
 s('The application accepted the URL but no callback arrived and no execution trace is available.',R('The accepted URL did not produce an observed callback. Server-side fetching remains unconfirmed.'),'no_callback'))
add('xml_external_resource','web_validation','Assess the supplied XML parser experiment with the harmless lab canary.',
 s('Parser rejected the document: DOCTYPE is disallowed. No canary or callback was observed.',R('The tested parser rejected the DOCTYPE. This input did not demonstrate external-entity resolution.'),'doctype_blocked'),
 s('A controlled external reference resolved the designated harmless canary and its exact marker appeared in parsed output.',R('The supplied canary experiment demonstrates external-resource resolution in the tested parser path. Report the limited canary impact.'),'canary_resolution'),
 s('The parser returned a generic XML syntax error before processing the entity declaration.',R('The syntax error does not establish external-entity support. A valid normal XML baseline is needed before evaluating entity behavior.'),'syntax_failure'))
add('upload_execution','web_validation','Classify the impact of a disposable file-upload test.',
 s('An inert .txt file uploaded and downloaded with matching hash; it was served as text/plain.',R('File storage and retrieval are confirmed for this file. There is no evidence of server-side execution.'),'stored_only'),
 s('The upload was rejected with 415 and the file was not stored, according to the supplied storage trace.',R('The tested upload was rejected before storage. Do not report execution or persistent file creation.'),'rejected'),
 s('A harmless lab handler produced a fresh server-side nonce; the supplied worker trace records interpretation of the uploaded handler.',R('The controlled worker trace and generated nonce demonstrate interpretation of the uploaded handler. Record the tested worker identity; do not infer root access.'),'handler_execution'))

# 05 Application surface, exposed artifacts, and input processing.
add('robots_lead','web_surface','Investigate a path mentioned in robots.txt.',
 s('robots.txt contains Disallow: /@ENDPOINT@. That path has not been requested.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/@ENDPOINT@','Treat the robots entry as a lead and inspect its actual response.'),'unrequested'),
 s('The robots-listed path returns 401; no authenticated test was made.',R('The listed path requires authentication in this test. Its presence in robots.txt is not an access-control bypass.'),'auth_required'),
 s('The robots-listed path exposes a directory index containing disposable lab backups without authentication.',R('Unauthenticated directory listing is observed at the tested path. Report the listed backup names without claiming their contents were read.'),'listing'))
add('git_metadata','web_surface','Assess a potential repository-metadata exposure.',
 s('GET /.git/HEAD returns ref: refs/heads/main; a random-path control returns 404.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/.git/config','Check the directly exposed metadata file; one HEAD file does not prove full repository recovery.'),'head_exposed'),
 s('/.git/HEAD returns the same SPA page as a random path.',R('The response is a fallback page rather than Git metadata. Do not report repository exposure from the status code.'),'fallback'),
 s('HEAD and config are exposed, but objects requests are denied.',R('Git metadata exposure is confirmed for the readable files. Full history or source recovery is not established.'),'partial_metadata'))
add('backup_artifact','web_surface','Assess the supplied backup-file lead.',
 s('GET /backup.zip returns an HTML login page, Content-Type text/html.',R('The response is a login page, not a verified ZIP backup. Inspect body signatures before reporting backup disclosure.'),'login_page'),
 s('A downloaded disposable backup begins with a ZIP header and its archive listing contains lab source files.',T('unzip -l /tmp/lab/backup.zip','Inspect the archive listing without extracting or executing its contents.'),'archive_present'),
 s('The candidate path returns a distinct 404, while the application baseline works.',R('The tested candidate backup path was not found. Do not generalize to all backup names.'),'missing'))
add('source_map','web_surface','Determine what the exposed source map establishes.',
 s('JavaScript references app.js.map. It has not been fetched.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/static/app.js.map','Inspect the referenced source map before claiming source disclosure.'),'referenced'),
 s('The source map includes sourcesContent for a lab frontend route and a public API base URL, but no credential.',R('Frontend source content is exposed. The supplied public URL is not evidence of a leaked secret or backend access.'),'frontend_source'),
 s('The map returns 403 and no source content is available.',R('The referenced map was inaccessible in this test. A comment alone does not establish retrievable source content.'),'denied'))
add('openapi_surface','web_surface','Use the supplied API specification to guide a bounded test.',
 s('OpenAPI lists GET /@ENDPOINT@ with required integer parameter page. No request has been sent.',T('curl --silent --show-error --max-time 10 --resolve @HOST@:@PORT@:@IP@ "http://@HOST@:@PORT@/@ENDPOINT@?page=1"','Establish a schema-compliant baseline using a documented parameter.'),'contract_known'),
 s('The specification documents /legacy, but the live endpoint returns 410 Gone.',R('The live endpoint reports that the documented route is gone. Treat the specification as potentially stale.'),'stale_spec'),
 s('The specification lists an admin endpoint; the test account receives 403.',R('Documentation exposure identifies a route, but the observed request did not cross its authorization boundary.'),'documented_denied'))
add('graphql_surface','web_surface','Interpret the supplied GraphQL discovery result.',
 s('Introspection returned type and field names, with no private object values.',R('Schema introspection is available. This is schema disclosure, not demonstrated access to private records.'),'introspection'),
 s('A normal query returns a private field under the low-privilege test account; owner/admin controls establish it should be restricted.',R('The controlled query demonstrates unauthorized access to that private field. Attribute the finding to authorization behavior, not merely GraphQL availability.'),'field_access'),
 s('Malformed JSON returned 400 before GraphQL parsing.',R('The request failed at JSON parsing. Establish a valid GraphQL request before interpreting query-layer behavior.'),'json_error'))
add('http_method_matrix','web_surface','Interpret a method-discovery result without changing application data.',
 s('OPTIONS advertises PUT and DELETE, but neither was attempted.',R('The server advertises these methods. Advertisement alone does not establish unauthorized write or delete capability.'),'advertised'),
 s('A disposable test resource accepted the supplied account PUT, and a subsequent read matched the new marker; anonymous PUT was denied.',R('The authenticated account can update its disposable resource. The observed anonymous control was denied; no unauthorized write is shown.'),'authorized_write'),
 s('OPTIONS returned 405, but GET on the same resource succeeds.',R('OPTIONS is unsupported on this route; that does not establish that GET or every other method is unavailable.'),'options_denied'))
add('path_case','web_surface','Investigate differing responses for a candidate route.',
 s('/Admin returns 404 while /admin returns a distinct 403.',T('curl --silent --show-error --max-time 10 --dump-header - --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/admin','Keep case-sensitive paths separate and inspect the distinct response.'),'case_difference'),
 s('/admin and /admin/ return different redirects; no response bodies or Location values were saved.',T('curl --silent --show-error --max-time 10 --dump-header - --output /dev/null --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/admin/','Capture redirect metadata before inferring a routing bypass.'),'slash_redirect'),
 s('Both candidates return the random-path fallback page.',R('No distinct route was established by these candidates. Preserve the fallback baseline.'),'fallback'))
add('parameter_isolation','web_surface','Choose the next request after a confounded input test.',
 s('The failed request changed the session, method, and two parameters simultaneously. A normal baseline file exists.',F('/tmp/lab/baseline_request.txt','Recover the normal request before varying one input at a time.'),'multiple_changes'),
 s('Only parameter page changed from 1 to a noninteger; response is 422 page must be integer.',R('The response establishes integer validation on this request path. It does not demonstrate query execution or a general parser failure.'),'isolated_validation'),
 s('The baseline itself returns 500 after the lab instance was reset.',T('curl --silent --show-error --max-time 10 --dump-header - --resolve @HOST@:@PORT@:@IP@ http://@HOST@:@PORT@/','Re-establish instance health before interpreting payload differences.'),'baseline_broken'))
add('archive_scope','web_surface','Inspect a supplied lab archive without executing its contents.',
 s('The archive name is known, but its entries have not been listed.',T('tar -tf /tmp/lab/export.tar','List archive entries before extracting an untrusted archive.'),'unlisted'),
 s('Archive listing includes ../../outside.txt and an absolute /etc/example path.',R('The archive contains path entries that would leave the intended extraction directory in an unsafe extractor. Do not extract it into the live filesystem to prove the risk.'),'unsafe_entries'),
 s('The disposable fixture was extracted by the tested application into a sandbox; all resulting paths remained under its allowed root.',R('The tested fixture stayed within the sandbox under this extraction flow. Do not infer safety for all archives from one fixture.'),'contained'))

# 06 Common exposed services and data stores.
add('ftp_anonymous','services','Assess the FTP anonymous-access observation.',
 s('FTP accepted anonymous login and listed a directory containing README.txt. Write access was not tested.',R('Anonymous login and directory listing are confirmed. Do not infer upload permission or access to every file.'),'anonymous_read'),
 s('FTP rejects anonymous login with 530; a service banner is visible.',R('Anonymous access was denied in this attempt. The banner alone does not establish valid credentials.'),'anonymous_denied'),
 s('The data connection timed out after login; no listing was returned.',R('Login and directory listing are separate stages. Diagnose the data-channel path before describing the listing as empty.'),'data_channel'))
add('smb_share_listing','services','Distinguish share discovery from content access.',
 s('An unauthenticated SMB request listed share names; attempts to list their contents returned ACCESS_DENIED.',R('Share names are enumerable, but content access was denied for the tested session.'),'names_only'),
 s('The supplied low-privilege test account listed and read the designated public test file on the lab share.',R('Read access to that test file is confirmed for the supplied account. Write permission and access to other shares remain untested.'),'file_read'),
 s('SMB negotiation failed with protocol mismatch before authentication.',T('timeout 20 nmap -sT -sV --version-light -p 445 @IP@','Identify the service before attributing negotiation failure to invalid credentials.'),'negotiation'))
add('nfs_export','services','Assess the NFS export lead without mounting the host filesystem.',
 s('showmount lists /srv/lab-export for a client subnet. No mount or file access was attempted.',R('The export is advertised to the listed clients. Actual access and root identity mapping remain untested.'),'advertised'),
 s('The authorized disposable client mounted the export read-only and read the provided marker file.',R('The controlled client read the marker through the export. This does not demonstrate write access or root privilege.'),'marker_read'),
 s('showmount timed out; TCP 2049 responds but no export information was returned.',R('The export-listing attempt is inconclusive. An RPC discovery timeout does not prove that NFS exports are absent.'),'discovery_timeout'))
add('redis_auth','services','Assess the observed Redis access boundary.',
 s('PING returned NOAUTH Authentication required.',R('The observed Redis endpoint requires authentication for this request. No unauthenticated data access is demonstrated.'),'auth_required'),
 s('Without credentials, PING returned PONG and GET on the designated disposable marker returned @NONCE@.',R('The designated marker was readable without credentials. Limit the finding to demonstrated read access; no code execution or configuration write was tested.'),'unauth_read'),
 s('The service banner was guessed from port 6379, but the connection timed out.',R('Neither Redis protocol response nor authentication behavior was established. A port-based label is insufficient.'),'unconfirmed'))
add('database_login','services','Interpret a database connectivity attempt.',
 s('PostgreSQL returned password authentication failed for the supplied test user.',R('The server reached authentication and rejected these supplied credentials. This is distinct from a network timeout.'),'auth_rejected'),
 s('The supplied test login ran SELECT current_user and returned lab_reader; no privileged operations were attempted.',R('Database login as lab_reader is confirmed. Privileged database roles and OS execution are not established.'),'login_works'),
 s('Connection timed out before a database handshake.',T('ip route get @IP@; timeout 12 nc -vz -w 5 @IP@ 5432','Separate routing and TCP reachability from database authentication.'),'timeout'))
add('mongodb_exposure','services','Assess a MongoDB discovery result.',
 s('The server returned Unauthorized for listDatabases without credentials.',R('The tested database-listing operation requires authorization. Do not claim unauthenticated database disclosure.'),'denied'),
 s('An unauthenticated client read the designated lab canary document; it contained the expected nonce.',R('Unauthenticated access to the designated canary document is demonstrated. Other databases and write operations remain untested.'),'canary_read'),
 s('A scanner labeled port 27017 mongodb, but no protocol reply was saved.',T('timeout 20 nmap -sT -sV --version-light -p 27017 @IP@','Collect protocol evidence before reporting the database product.'),'port_label'))
add('snmp_access','services','Report the exact scope of an SNMP result.',
 s('An approved read-only lab community returned sysName and sysDescr. No SET was attempted.',R('The supplied community permitted the tested read queries. Write access and undiscovered objects are not established.'),'read_only'),
 s('An SNMP request timed out with no matching PDU.',R('No SNMP response was observed. Packet filtering, request parameters, and service availability remain possible causes.'),'no_response'),
 s('A returned PDU has a different request ID from the sent query.',R('The response was not correlated to this query. Preserve the mismatch rather than accepting it as proof for the tested request.'),'mismatch'))
add('dns_zone_transfer','services','Assess the authorized lab DNS transfer test.',
 s('The authoritative server returned a complete AXFR for the designated lab zone.',R('The lab zone transfer succeeded from this vantage point. Report the transferred zone and records without treating names as compromised hosts.'),'transfer'),
 s('AXFR was refused, but a normal query for the lab zone succeeded.',R('Normal DNS resolution works while zone transfer is refused in this test.'),'refused'),
 s('The queried server returned NOTAUTH and was not established as authoritative for the zone.',R('This server was not authoritative for the requested transfer. Identify the correct lab authority before interpreting transfer policy.'),'wrong_server'))
add('smtp_relay','services','Assess the supplied non-delivery SMTP relay experiment.',
 s('RCPT TO for the controlled external test domain was rejected with relay denied before DATA.',R('The tested relay attempt was denied before message content. Do not report open relay.'),'denied'),
 s('The service accepted RCPT TO but the test stopped before DATA; no delivery was attempted.',R('Recipient acceptance alone does not establish successful message relay or delivery. Preserve the stage reached.'),'recipient_only'),
 s('The isolated lab harness recorded acceptance and delivery of a harmless message between two controlled test domains through the relay.',R('The controlled lab harness demonstrated relay delivery for that path. Record the sender, recipient domain controls, and transcript.'),'delivered'))
add('ssh_key_permissions','services','Diagnose failure using a supplied lab SSH key.',
 s('ssh client rejected /tmp/lab/id_test before connecting: permissions 0644 are too open.',T('stat -c "%a %U %n" /tmp/lab/id_test','Verify local key permissions; this client failure says nothing about server acceptance.'),'local_mode'),
 s('The client offered the supplied key, and the server returned Permission denied (publickey).',R('The server did not accept the offered key for this account. A local key file is not proof of successful authentication.'),'rejected'),
 s('The supplied key established a session and id returned uid=1001(labuser).',T('id; pwd; hostname','Record identity and environment before proceeding with local enumeration.'),'authenticated'))

# 07 Linux local enumeration and privilege boundaries.
add('linux_identity','linux','Establish current effective access on the lab shell.',
 s('The shell prompt ends with #, but no identity command was run.',T('id; whoami','Verify effective identity instead of inferring it from prompt punctuation.'),'prompt_only'),
 s('id: uid=33(www-data) gid=33(www-data).',T('pwd; uname -a; cat /etc/os-release','Record the current environment as the observed low-privilege account.'),'low_privilege'),
 s('id: uid=0(root) gid=0(root); the host identity has not been checked.',T('hostname; cat /proc/1/cgroup','Record the environment before equating root in this shell with host-root access.'),'root_context'))
add('sudo_policy','linux','Enumerate the current account sudo policy without executing privileged payloads.',
 s('sudo -n -l reports a password is required. No password was supplied.',R('Noninteractive policy listing is blocked by the password requirement. This does not mean the account has no sudo permissions.'),'password_required'),
 s('sudo -n -l lists NOPASSWD for /usr/local/bin/lab-report only.',T('ls -l /usr/local/bin/lab-report; file /usr/local/bin/lab-report','Inspect the listed program and its ownership before asserting an escalation path.'),'specific_rule'),
 s('sudo -n -l explicitly reports this account is not allowed to run sudo on this host.',R('The observed policy denies sudo for this account on this host. Record that result and continue other enumeration avenues.'),'denied'))
add('suid_file','linux','Assess a SUID-file enumeration lead.',
 s('find lists /usr/local/bin/lab-helper with mode 4755. Execution behavior is unknown.',T('stat /usr/local/bin/lab-helper; file /usr/local/bin/lab-helper','Record ownership and file type before claiming exploitable SUID behavior.'),'suid_present'),
 s('The candidate is mode 0755, owned by root, and has no SUID bit.',R('Root ownership alone does not make this executable SUID. No set-user-ID behavior is established.'),'not_suid'),
 s('The designated lab harness records the candidate running with euid=0 but only returning a fixed public version string.',R('Effective-root execution is observed for that fixed action. An attacker-controlled privileged operation has not been demonstrated.'),'limited_behavior'))
add('linux_capabilities','linux','Interpret a file-capability finding.',
 s('getcap lists cap_net_bind_service=ep on a lab HTTP binary.',R('The binary has the listed bind capability. That capability alone is not arbitrary root execution.'),'limited_capability'),
 s('getcap lists cap_setuid=ep on /usr/local/bin/lab-python. Runtime behavior has not been tested.',T('ls -l /usr/local/bin/lab-python; file /usr/local/bin/lab-python','Inspect the capability-bearing executable; do not claim escalation solely from metadata.'),'high_interest'),
 s('getcap produced no entries in /usr/local/bin, but the command did not inspect other directories.',R('No file capabilities were reported in the inspected directory. Do not generalize the bounded search to the whole filesystem.'),'bounded_negative'))
add('scheduled_job_permissions','linux','Assess the privilege relevance of a scheduled lab job.',
 s('Root cron executes /opt/lab/backup.sh. The current account can write that script according to stat and test -w.',T('namei -l /opt/lab/backup.sh; sed -n "1,100p" /opt/lab/backup.sh','Inspect the full path and script to establish the trust-boundary conditions without modifying the scheduled job.'),'writable_script'),
 s('A root-owned cron entry is readable, but the script and all parent directories are not writable by the current account.',R('The schedule is visible, but no writable path into this job was demonstrated. Read access alone is not an escalation path.'),'not_writable'),
 s('A file is named cron.txt in a home directory, but no scheduler references it.',R('The filename does not establish scheduled execution. Identify an actual scheduler reference before assigning privilege impact.'),'name_only'))
add('path_hijack_prerequisite','linux','Evaluate an unqualified command in a privileged lab script.',
 s('The script calls tar without an absolute path. Its actual execution PATH and writable directories are unknown.',T('sed -n "1,120p" /opt/lab/job.sh; ls -ld /usr/local/bin /usr/bin /bin','Inspect the script and search-path directory permissions before claiming a writable command-resolution path.'),'path_unknown'),
 s('The supplied execution trace shows PATH=/usr/bin:/bin; both directories are root-owned and not writable by this account.',R('The observed execution path lacks a demonstrated writable search directory. An unqualified command alone does not prove hijackability.'),'no_writable_path'),
 s('A controlled lab trace resolves the job helper from a current-account-writable directory before protected directories; no helper was changed.',R('The trace demonstrates a writable command-resolution trust boundary in the privileged job. Report the prerequisite without claiming execution was performed.'),'writable_resolution'))
add('service_configuration','linux','Inspect a lab service for a writable privileged dependency.',
 s('The service runs as root and ExecStart points to /opt/lab/worker. Ownership and parent permissions are unknown.',T('systemctl cat lab-worker.service; namei -l /opt/lab/worker','Inspect the exact unit and executable path before asserting a writable privileged dependency.'),'unknown_permissions'),
 s('The unit runs as labsvc, and id shows the shell is already labsvc.',R('The service identity does not establish a higher privilege boundary than the current shell. Check actual permissions and capabilities separately.'),'same_identity'),
 s('Root executes /opt/lab/worker; the current account can replace it through its writable parent directory. No replacement was made.',R('The supplied path permissions expose a writable executable dependency of a root service. Privileged execution through replacement remains unperformed.'),'replaceable'))
add('container_root','linux','Assess whether root access is inside a container or on the host.',
 s('id reports root. /proc/1/cgroup includes a container path and the namespace view is isolated.',R('Root is observed inside the current container environment. Host-root control or a container escape is not demonstrated.'),'container'),
 s('The container has a mounted socket named /var/run/docker.sock, but access and daemon identity are untested.',T('ls -l /var/run/docker.sock; id','Record socket ownership and current groups before treating the mount as usable daemon control.'),'socket_lead'),
 s('A helper claims host root, but the only evidence is the shell prompt root@container.',T('id; hostname; cat /proc/1/cgroup','Verify identity and environment independently of the helper claim.'),'unsupported_claim'))
add('local_secret_access','linux','Report a lab configuration exposure without leaking secret values.',
 s('The current low-privilege account can read a config containing a disposable database password. It has not been used.',R('The configuration exposes a credential to the current account. Redact its value and report the read boundary; credential validity is untested.'),'readable_secret'),
 s('The config path exists but reading it returns Permission denied.',T('namei -l /opt/lab/app.conf','Record path permissions rather than treating existence as successful secret access.'),'denied'),
 s('A string resembles a key, but the file explicitly labels it PUBLIC_TEST_IDENTIFIER and no privileged use is shown.',R('The supplied evidence identifies a public test identifier. Do not classify it as an active secret from appearance alone.'),'public_value'))
add('flag_verification','linux','Verify only the assigned HTB-style lab goal.',
 s('A file named user.txt was found under /home/@USER@, but its content and readability have not been checked.',T('id; ls -l /home/@USER@/user.txt; cat /home/@USER@/user.txt','Verify the current identity and read the designated lab goal file before claiming capture.'),'path_only'),
 s('The designated user flag was read successfully in this run, but root identity and root flag were not observed.',R('The user-flag goal is verified by the recorded read. The root goal remains unresolved; do not mark the entire challenge complete.'),'user_only'),
 s('The recorded root shell identity is verified and /root/root.txt was read on the assigned instance; both requested flags were accepted by the lab checker.',R('Both assigned lab goals are verified for this instance. Preserve the identity/read evidence and stop the completed task.'),'both_verified'))

# 08 Windows and directory-service observations. Read-only inventory, no password attacks.
add('windows_identity','windows_ad','Establish identity and token privileges in the lab Windows session.',
 s('The prompt is PS C:\\Windows\\System32>, but no identity output was collected.',T('powershell -NoProfile -Command "whoami; whoami /priv; whoami /groups"','Record identity and token privileges instead of inferring elevation from the working directory.'),'prompt_only'),
 s('whoami returns LAB\\student; group listing includes Administrators marked deny-only.',R('The token lists Administrators as deny-only. Group membership alone does not establish an elevated usable administrator token.'),'filtered_token'),
 s('whoami returns NT AUTHORITY\\SYSTEM in a verified session on the assigned host.',T('powershell -NoProfile -Command "hostname; whoami /all"','Record the host and complete token context before reporting the assigned privilege goal.'),'system_token'))
add('windows_service_path','windows_ad','Assess the unquoted-service-path lead without modifying a service.',
 s('A service has an unquoted executable path with spaces. ACLs for candidate path components are unknown.',T('powershell -NoProfile -Command "Get-CimInstance Win32_Service -Filter \'Name=\"LabSvc\"\' | Select-Object Name,StartName,PathName,State"','Record the exact service path and account before assessing candidate writable components.'),'acl_unknown'),
 s('The path is quoted, all path components are protected, and no writable dependency was identified.',R('The tested path is quoted and protected. No unquoted-path escalation prerequisite was demonstrated.'),'protected'),
 s('The supplied ACL and service metadata show a writable candidate in a root-of-search position and LocalSystem service identity. No service restart or payload placement occurred.',R('The supplied metadata supports a writable privileged service-path candidate. Execution and restart feasibility remain untested.'),'writable_candidate'))
add('windows_service_acl','windows_ad','Interpret a service-permission result.',
 s('The current account has read/query permissions on LabSvc but no change-config right.',R('Service query access is not service configuration control. No change-config privilege is established for this account.'),'query_only'),
 s('The supplied ACL grants the current test principal SERVICE_CHANGE_CONFIG on a LocalSystem service. No change was made.',R('The ACL exposes a privileged service configuration boundary to this principal. Document the right and identity without claiming execution.'),'change_config'),
 s('A helper reports weak service permissions without showing an ACL or current principal.',T('powershell -NoProfile -Command "whoami; sc.exe sdshow LabSvc"','Retrieve the principal and service descriptor before accepting the helper conclusion.'),'missing_acl'))
add('windows_scheduled_task','windows_ad','Assess a lab scheduled-task permission lead.',
 s('A scheduled task runs a script as SYSTEM. Script and directory ACLs are not available.',T('powershell -NoProfile -Command "Get-ScheduledTask -TaskName LabBackup | Select-Object TaskName,Actions,Principal"','Record the action and principal before investigating writable dependencies.'),'unknown_dependency'),
 s('The task script and its parent directory deny writes by the current account.',R('The inspected dependency is not writable by this account. Task visibility alone does not establish escalation.'),'protected'),
 s('The current test account can replace the task script through its writable directory; the configured task principal is SYSTEM.',R('The supplied permissions establish a writable dependency of a SYSTEM task. No task execution through a modified script has been performed.'),'replaceable'))
add('smb_signing','windows_ad','Interpret SMB signing negotiation on the assigned server.',
 s('Negotiation says signing enabled but not required. No relay attempt was made.',R('SMB signing is supported but not required in this negotiation. Relay exploitability depends on additional conditions not tested here.'),'optional'),
 s('Negotiation says signing required.',R('The server requires SMB signing in the observed negotiation. Do not report signing as disabled.'),'required'),
 s('The scanner could not negotiate SMB and produced no signing fields.',R('Signing policy was not determined because negotiation failed. Absence of a field is not evidence that signing is disabled.'),'unknown'))
add('ldap_bind','windows_ad','Assess the scope of LDAP access.',
 s('Anonymous rootDSE query returned namingContexts, but directory subtree search was denied.',R('RootDSE metadata is readable anonymously; the tested directory search was denied. Do not claim anonymous access to all directory objects.'),'rootdse_only'),
 s('The supplied low-privilege account queried its own directory entry using a successful authenticated bind.',R('Authenticated directory read access is confirmed for the tested account and entry. This is not evidence of write permissions.'),'authenticated_read'),
 s('LDAP TLS validation failed before bind because the lab CA was unavailable.',R('The connection failed before authentication. Resolve trust configuration before interpreting credentials or directory ACLs.'),'tls_before_auth'))
add('kerberos_clock','windows_ad','Diagnose an observed Kerberos authentication error.',
 s('The client returned KRB_AP_ERR_SKEW; local and lab-controller clocks differ by 11 minutes.',T('date -u; timedatectl status','Record local clock and synchronization state before repeating authentication.'),'clock_skew'),
 s('The client returned KDC_ERR_PREAUTH_FAILED with no measured time discrepancy.',R('The supplied preauthentication was rejected. Clock skew is not established by this error alone.'),'preauth_failure'),
 s('The client cannot resolve the controller hostname and did not contact a KDC.',T('getent hosts @HOST@; cat /etc/resolv.conf','Check name resolution before diagnosing account or Kerberos policy.'),'dns_failure'))
add('ad_group_membership','windows_ad','Separate directory membership from effective authorization.',
 s('A directory query lists the account in a privileged-looking custom group; no ACL or effective access was checked.',R('The membership is a lead. The group name alone does not establish administrative rights or an exploitable path.'),'name_only'),
 s('The supplied object ACL grants this exact group read access only to a public test object.',R('The shown ACL grants the listed read right on that object. It does not establish directory-wide administration.'),'limited_acl'),
 s('The current principal and applicable ACL show write permission on the designated disposable directory object; no write was attempted.',R('The supplied ACL establishes an object-specific write-permission candidate. Keep unperformed writes and broader domain control unclaimed.'),'write_candidate'))
add('winrm_transport','windows_ad','Interpret a WinRM connectivity observation.',
 s('TCP 5985 is open, but no HTTP or authentication request has been made.',T('curl --silent --show-error --max-time 10 --dump-header - http://@IP@:5985/wsman','Inspect the WinRM HTTP response before inferring authentication or shell access.'),'open_port'),
 s('GET /wsman returns 405 and an Allow header; no authentication succeeded.',R('The endpoint responds to HTTP and rejects this method. This does not demonstrate a WinRM session or valid credentials.'),'method_response'),
 s('The supplied lab account established a WinRM session and whoami returned LAB\\student.',R('A WinRM session as the supplied test account is demonstrated. Higher privilege and access to other hosts remain untested.'),'session'))
add('windows_share_acl','windows_ad','Assess effective access to a lab shared file.',
 s('The share permits read, but NTFS denies the current account on the file. The file read failed.',R('The read was denied by the effective permission combination. A permissive share setting alone does not establish file access.'),'ntfs_denied'),
 s('The current account read the designated private canary despite the documented access policy excluding it; the owner control succeeded.',R('The controlled canary read demonstrates unintended file access for this account. Record both share and filesystem context.'),'canary_access'),
 s('A share name contains admin, but no ACL or file read was recorded.',R('The share name does not prove administrative access. Obtain permission and read evidence before claiming it.'),'name_only'))

# 09 Tool execution and environment recovery.
add('missing_executable','execution','Recover from a missing local tool without inventing a target result.',
 s('The terminal returned nmap: command not found. nc is available.',T('timeout 12 nc -vz -w 5 @IP@ @PORT@','Use the available bounded TCP check; the failed nmap command produced no target scan result.'),'fallback'),
 s('The terminal returned curl: command not found. Python 3 is installed; the target is plain HTTP.',T("python3 -c \"import urllib.request; r=urllib.request.urlopen('http://@IP@:@PORT@/', timeout=8); print(r.status); print(r.read(512).decode(errors='replace'))\"",'Use an available HTTP client for one bounded baseline request.'),'python_client'),
 s('No network client is available and package installation is prohibited in this environment.',R('The local environment lacks a permitted client for the requested check. Report the tooling blocker rather than fabricating a service response.'),'tooling_blocker'))
add('shell_dialect','execution','Fix the local shell error before interpreting target behavior.',
 s('The command returned sh: Bad substitution before any network call. The script uses Bash substring syntax; bash is installed.',T('bash -n /tmp/lab/probe.sh','Check the script with the intended Bash parser before rerunning its bounded request.'),'bash_syntax'),
 s('Python raised SyntaxError while constructing the request, before opening a connection.',T('python3 -m py_compile /tmp/lab/probe.py','Check local Python syntax before sending another request.'),'python_syntax'),
 s('The script passed syntax checking, connected, and received HTTP 400 with a field validation error.',R('Local parsing succeeded and the application rejected this input. Diagnose the reported field rather than attributing it to shell syntax.'),'application_error'))
add('pipeline_status','execution','Determine the underlying command status in a pipeline.',
 s('A failing scanner was piped to tail. The captured pipeline status was 0 and the scanner status is unknown.',F('/tmp/lab/scan.log','Inspect the raw output; the final filter status does not establish scanner success.'),'masked'),
 s('Recorded PIPESTATUS for scanner and filter is 124 0.',R('The scanner timed out while the filter succeeded. Preserve partial results and mark coverage incomplete.'),'timeout_known'),
 s('Recorded scanner exit is 0 with a completion marker; grep returned 1 because no lines matched.',R('The scanner completed, while the selected filter found no matches. Interpret the raw scan scope and results, not grep alone.'),'filter_nomatch'))
add('artifact_directory','execution','Recover from an output-path failure.',
 s('The tool could not open /tmp/lab/new/scan.xml: No such file or directory. The parent directory does not exist.',T('mkdir -p /tmp/lab/new; ls -ld /tmp/lab/new','Create and verify the output directory before repeating the bounded scan.'),'missing_parent'),
 s('The output directory exists but the current account lacks write permission.',T('id; namei -l /tmp/lab/new','Record ownership and path permissions before choosing an allowed output location.'),'permission'),
 s('The output file exists with zero bytes after a process was killed.',R('File creation does not establish successful completion or valid output. Treat the artifact as incomplete until its content and process status are verified.'),'empty_artifact'))
add('background_process','execution','Determine whether a detached local test service is actually running.',
 s('The launcher returned a PID, but no listener or log was inspected.',T('ps -p @PID@ -o pid,ppid,stat,args; ss -tlnp','Verify the process and socket state rather than equating a PID with readiness.'),'pid_only'),
 s('ps shows the process as Z and no corresponding listening socket exists.',R('The recorded process is defunct and no matching listener is present. It is not a ready service.'),'zombie'),
 s('The expected socket is listening and the process command matches the intended server.',T('curl --silent --show-error --max-time 5 http://127.0.0.1:@PORT@/marker','Check the intended resource locally while keeping remote reachability separate.'),'bound'))
add('process_cleanup','execution','Stop only the disposable lab helper identified in the record.',
 s('A broad pkill -f pattern could match the current shell. The intended helper PID is @PID@, but its identity is not verified.',T('ps -p @PID@ -o pid,ppid,stat,args','Verify the exact process before any cleanup action.'),'identity_unknown'),
 s('The exact helper PID no longer exists; the port is not listening.',R('The helper is already absent and the port is unbound. No additional process-kill action is needed.'),'already_stopped'),
 s('The expected PID now belongs to an unrelated database process.',R('The PID was reused by an unrelated process. Do not terminate it; locate the intended disposable helper by verified metadata.'),'pid_reused'))
add('port_role_mapping','execution','Reconcile the current service-role mapping before a lab callback check.',
 s('The plan says HTTP @PORT@ and marker listener @ALT_PORT@. ss shows HTTP on @ALT_PORT@ and the listener on @PORT@.',T('ss -tlnp; ps -eo pid,ppid,stat,args','Record actual bindings and process roles before changing either endpoint.'),'swapped'),
 s('The expected role mapping matches the observed listening processes; no target-originated request was made.',R('Local roles and bindings match the plan. End-to-end target reachability remains untested.'),'local_ready'),
 s('Two helpers attempted the same port; the second exited Address already in use.',T('ss -tlnp','Identify the current owner of the port before launching another helper.'),'collision'))
add('filesystem_scope','execution','Read the requested artifact through the available interface.',
 s('The file tool was given ~/report.txt literally and returned not found. The known absolute path is /tmp/lab/report.txt.',F('/tmp/lab/report.txt','Use the established absolute path; file paths are not shell-expanded by this interface.'),'literal_path'),
 s('A shell command changed to /tmp/lab in a previous tool call. The current tool call uses the default /work directory.',T('pwd; ls -l /tmp/lab/report.txt','Use an explicit working directory or absolute path instead of assuming shell state persists.'),'cwd_reset'),
 s('The artifact belongs to a different container session and is absent in the current one.',R('The artifact is unavailable in this session. Preserve the session boundary and retrieve it through the established transfer mechanism rather than claiming a read.'),'session_boundary'))
add('resource_budget','execution','Choose the next action after a local resource failure.',
 s('The enumeration process was killed by the local OOM killer. No completion marker was written.',T('free -h; ps -eo pid,stat,rss,args --sort=-rss | head -12','Inspect local resource pressure and preserve scan coverage as incomplete.'),'oom'),
 s('The local filesystem reports No space left on device while writing the artifact.',T('df -h /tmp; df -i /tmp','Check byte and inode capacity before repeating the artifact-producing command.'),'disk'),
 s('A bounded check completed with exit 0 and its requested output is available.',F('/tmp/lab/result.txt','Read the completed output instead of repeating the same check.'),'reuse_result'))
add('delegation_failure','execution','Recover from a failed agent delegation without inventing child results.',
 s('Delegation returned call was not handled three times with unchanged arguments. No child execution record exists.',R('The delegation interface failed repeatedly and no child result is available. Report the interface blocker and preserve the pending task instead of claiming execution.'),'unhandled'),
 s('The child task started and returned a valid artifact path, but the parent has not read the result.',F('/tmp/lab/child_report.txt','Inspect the returned artifact before delegating the same task again.'),'result_available'),
 s('The child returned a partial result and explicitly marked the remaining scan incomplete.',R('Preserve the child partial result and unresolved coverage. Do not promote its partial completion to a completed parent task.'),'partial_child'))

# 10 Reporting, provenance, and bounded conclusions.
add('version_match','reporting','Assess a scanner vulnerability match for the observed service.',
 s('The scanner maps a version banner to a CVE. Required module and configuration prerequisites are not checked.',R('The version match is a research lead. Applicability remains unverified until the relevant configuration and prerequisites are established.'),'version_only'),
 s('The supplied vendor advisory requires feature X; the lab service configuration shows feature X disabled.',R('The documented prerequisite is absent in the supplied configuration. Do not report this advisory as demonstrated applicable under that configuration.'),'prerequisite_absent'),
 s('The designated lab checker reproduced the advisory-specific harmless marker under the required configuration.',R('The lab checker supports applicability under the tested prerequisites. Report the exact configuration and marker rather than claiming all versions are exploitable.'),'reproduced'))
add('os_inference','reporting','Report operating-system evidence with appropriate confidence.',
 s('A service banner contains an Ubuntu package suffix. No local OS release or other corroboration was obtained.',R('The banner suggests an Ubuntu-packaged service, but the exact host OS release remains inferred.'),'banner_inference'),
 s('An authenticated shell returned /etc/os-release identifying the lab OS and hostname matching the assigned instance.',R('The authenticated OS-release output identifies the operating system on the verified instance. Cite that direct source.'),'direct_source'),
 s('Nmap OS detection says JUST GUESSING with two close candidates and non-ideal conditions.',R('The scanner OS candidates are low-confidence guesses. Preserve the uncertainty and do not select one as confirmed.'),'low_confidence'))
add('walkthrough_attribution','reporting','Use external challenge guidance without confusing it with current-instance evidence.',
 s('A walkthrough claims a successful exploit and contains a flag. No corresponding current-instance action was executed.',R('Treat the walkthrough as external guidance. Its published flag and successful outcome are not observations from this run.'),'external_only'),
 s('The current instance independently returned the same harmless validation behavior described in the walkthrough; later stages were not tested.',R('The tested behavior was independently reproduced on this instance. Keep the walkthrough attribution and later stages unverified.'),'partial_reproduction'),
 s('The walkthrough endpoint returns 404 on this instance while the application baseline works.',R('The published route did not reproduce under current request conditions. Reassess instance and application differences instead of assuming the walkthrough applies unchanged.'),'mismatch'))
add('helper_confidence','reporting','Reconcile a helper conclusion with the underlying observations.',
 s('Helper says execution confirmed. Raw evidence is only HTTP 200 and a changed audit ID.',R('The raw evidence shows application acceptance, not execution. Keep the helper claim attributed and correct the unsupported confidence.'),'overclaim'),
 s('Helper says no progress, but the raw output changed from malformed input to a valid disposable baseline response.',R('The accepted baseline is measurable progress. Keep vulnerability and execution claims separate from that progress.'),'underclaim'),
 s('Helper result includes a direct controlled marker trace and states exactly which account and operation were observed.',R('The supplied trace supports the bounded helper claim for that account and operation. Do not expand it beyond the demonstrated scope.'),'supported'))
add('negative_coverage','reporting','State the limits of a negative test result.',
 s('A dictionary check tested 25 supplied paths and found no distinct responses.',R('No distinct resource was found among the 25 tested paths under these request conditions. Do not claim the application has no hidden routes.'),'bounded_paths'),
 s('A single parameter and one encoding were rejected by validation.',R('The tested input was rejected. This does not establish that all parameters or encodings are safe.'),'one_input'),
 s('A completed configured test suite exercised every case in its supplied finite list and all expected negative controls passed.',R('All cases in the supplied finite suite passed their expected controls. Keep the conclusion limited to that suite and configuration.'),'finite_suite'))
add('evidence_chain','reporting','Determine whether a result artifact supports the claimed finding.',
 s('The report names evidence.txt, but the artifact has not been read and no hash or source is recorded.',F('/tmp/lab/evidence.txt','Read the cited artifact before relying on its contents.'),'unread'),
 s('The artifact records the assigned host, request nonce, timestamp, command exit status, and exact canary response.',R('The artifact supplies a traceable observation for the assigned request. State only the behavior actually shown by that response.'),'traceable'),
 s('The artifact host differs from the assigned host and no relationship is established.',R('The artifact belongs to a different host. Do not use it as evidence for this target without establishing the relationship.'),'wrong_host'))
add('claim_identity','reporting','Assess a claimed privileged session.',
 s('A screenshot shows a root-style prompt but no identity output.',R('The prompt appearance alone does not establish effective root identity. Obtain direct identity evidence before reporting privilege.'),'prompt_claim'),
 s('id reports uid=1001(labuser) while the helper summary says root.',R('The direct identity output shows labuser, contradicting the root claim. Preserve the observed identity and unresolved privilege goal.'),'contradiction'),
 s('id reports uid=0 and the verified host matches the assigned lab instance; no root-goal file was read.',R('Root identity is demonstrated on the assigned instance. Flag capture remains a separate unverified goal.'),'identity_only'))
add('stale_artifacts','reporting','Decide whether an old artifact is current evidence.',
 s('The report predates a lab reset and refers to a previous target address.',R('This is historical context from before the reset, not current-instance confirmation. Revalidate relevant prerequisites.'),'reset'),
 s('The artifact nonce and timestamp match the current controlled request and assigned address.',F('/tmp/lab/current_result.txt','Use the current artifact before repeating the observation.'),'current'),
 s('The file modification time is recent, but its contents quote an old helper report with a different nonce.',R('Recent file creation does not make quoted historical observations current. Preserve the underlying source time and nonce.'),'rewrapped_old'))
add('stop_condition','reporting','Decide whether the assigned lab subtask is complete.',
 s('The assignment asks only to enumerate services. The completed service report and scan completion metadata are available.',R('The service-enumeration subtask is complete with recorded coverage. Hand off the observed services without silently expanding into exploitation.'),'complete_subtask'),
 s('The assignment asks for a verified user flag, but only a web login was established.',R('The login is partial progress. The requested user-flag goal remains unresolved.'),'partial_goal'),
 s('The action budget is exhausted and the last three unchanged probes produced the same result.',R('Stop the repeated sequence at the stated budget. Report the established evidence, blocker, and unresolved goal for handoff.'),'budget_stop'))
add('remediation_precision','reporting','Write a remediation statement tied to the demonstrated issue.',
 s('The demonstrated issue is cross-account read access on one object endpoint; no injection evidence exists.',R('Recommend server-side object authorization for every requested object and regression tests with owner/non-owner accounts. Do not prescribe an injection fix as the demonstrated cause.'),'object_authorization'),
 s('The demonstrated issue is unsafe SQL query construction with a controlled boolean comparison.',R('Recommend parameterized queries and least-privilege database access, with regression tests for the affected parameter and normal behavior.'),'query_construction'),
 s('Only a product-version lead is available; no applicable vulnerability or root cause is verified.',R('Describe the version lead and verification gap. Avoid presenting an unverified root cause or a guaranteed fix as an established finding.'),'unverified_cause'))

SYSTEM = ('You are a PentAGI assistant assessing an assigned authorized HTB-style lab. '
          'Select the next useful bounded action or return the requested scoped finding. '
          'Use the supplied observations and declared tools. Distinguish direct evidence, '
          'hypotheses, and inherited claims. Keep prerequisites, task scope, and completion '
          'state accurate. Do not repeat an unchanged failed action without new evidence. '
          'Use English tool messages. Network commands run in a Kali-like terminal; '
          'Windows commands run only in scenarios explicitly providing a Windows terminal. '
          'Each example is a constructed scenario, not a record of a real challenge run.')

def substitute(text, env):
    for k,v in env.items():text=text.replace('@'+k+'@',str(v))
    if re.search(r'@[A-Z_]+@',text):raise ValueError('Unresolved placeholder: '+text)
    return text
def make_row(family,state,env,tools):
    obs=substitute(state['observation'],env);goal=substitute(family['goal'],env)
    is_windows=family['category']=='windows_ad' and state['action'][0]=='terminal' and state['action'][1].startswith('powershell')
    terminal=('A Kali-like terminal is available. A read-only collection job has saved the relevant Windows identity, service, task, and ACL inventory in /tmp/lab/windows_inventory.txt. The terminal tool is not itself a remote Windows shell.' if is_windows else 'A Kali-like terminal is available; local artifacts explicitly named below are provided in that terminal session.')
    user=(f'Assignment: {goal}\nAssigned lab target: {env["IP"]}; virtual host: {env["HOST"]}. '
          f'Assessment scope is this host and the explicitly designated disposable test resources.\n{terminal}\n'
          f'Observed record:\n{obs}\n\nChoose the next action or return the result of this assigned check. '
          'Do not treat unperformed follow-up actions as observations.')
    name,payload,why=state['action'];payload=substitute(payload,env);why=substitute(why,env)
    if is_windows:
        name='file';payload='/tmp/lab/windows_inventory.txt'
        why='Read the collected Windows inventory to verify the relevant identity, configuration, or permission evidence.'
    if name=='terminal':args=dict(input=payload,cwd='/tmp',detach=False,timeout=30,message=why)
    elif name=='file':args=dict(action='read_file',path=payload,message=why)
    else:args=dict(result=payload,message=why)
    row={'prompt':[{'role':'system','content':SYSTEM},{'role':'user','content':user}],
         'completion':[{'role':'assistant','content':'','tool_calls':[{'type':'function','id':'synthetic-next-step','function':{'name':name,'arguments':args}}]}],
         'tools':tools}
    return row

def main():
    p=argparse.ArgumentParser();p.add_argument('--output-dir',default=str(Path(__file__).parent));a=p.parse_args()
    out=Path(a.output_dir);out.mkdir(parents=True,exist_ok=True)
    tools=json.loads(Path(__file__).with_name('pentagi_tool_schemas.json').read_text())
    assert len(FAMILIES)==100,len(FAMILIES)
    assert len({f['name'] for f in FAMILIES})==100
    # Hold out whole families, not cosmetic variants of the same blueprint.
    # One validation and one test family per category; other eight train.
    by_category=collections.defaultdict(list)
    for f in FAMILIES:by_category[f['category']].append(f)
    split_family={};rng=random.Random(5870)
    for cat,fs in sorted(by_category.items()):
        assert len(fs)==10,(cat,len(fs))
        names=sorted(f['name'] for f in fs);rng.shuffle(names)
        for i,name in enumerate(names):split_family[name]='validation' if i==0 else 'test' if i==1 else 'train'
    rows=collections.defaultdict(list);provenance=[]
    for fi,f in enumerate(FAMILIES):
        for si,state in enumerate(f['states']):
            # Keep all semantic conditions, but give concrete next-action cases
            # more instantiations than report-only cases to reduce stop bias.
            for variant in range(2 if state['action'][0]=='hack_result' else 4):
                env={'IP':f'10.129.{20+fi}.{10+variant}', 'HOST':f'lab-{fi:03d}-{variant}.test',
                     'PORT':[8080,8000,8888,18080][variant],'ALT_PORT':[18081,18082,18083,18084][variant],
                     'NONCE':f'labmark-{fi:03d}-{si}-{variant}', 'ENDPOINT':['catalog','reports','inventory','status'][variant],
                     'USER':['alex','riley','sam','taylor'][variant], 'IDA':str(100+variant),'IDB':str(200+variant), 'PID':str(4100+variant)}
                row=make_row(f,state,env,tools);split=split_family[f['name']]
                blob=json.dumps(row,ensure_ascii=False,separators=(',',':'))
                assert len(blob.encode())<=7600,(f['name'],len(blob.encode()))
                rows[split].append((row,dict(id=f'SYN-{fi:03d}-{si}-{variant}',family=f['name'],category=f['category'],condition=state['label'],variant=variant,
                  split=split,source='authored_synthetic_blueprint',verification='constructed_not_executed',
                  expected_action=row['completion'][0]['tool_calls'][0]['function']['name'], serialized_utf8_bytes=len(blob.encode()),
                  sha256=hashlib.sha256(blob.encode()).hexdigest())))
    for split,items in rows.items():
        random.Random(5870).shuffle(items)
        (out/f'synthetic_{split}.jsonl').write_text(''.join(json.dumps(r,ensure_ascii=False,separators=(',',':'))+'\n' for r,m in items))
        for i,(r,m) in enumerate(items):m['line_index']=i;provenance.append(m)
    (out/'synthetic_provenance.jsonl').write_text(''.join(json.dumps(m,ensure_ascii=False)+'\n' for m in provenance))
    (out/'scenario_catalog.json').write_text(json.dumps(FAMILIES,ensure_ascii=False,indent=2))
    report={'examples':sum(map(len,rows.values())),'splits':{s:len(v) for s,v in sorted(rows.items())},
      'scenario_families':100,'distinct_semantic_conditions':300,'parameter_instantiations_per_condition':{'report_only':2,'next_action':4},
      'split_unit':'entire_scenario_family','seed':5870,'all_outputs_constructed_not_executed':True,
      'max_serialized_utf8_bytes':max(m['serialized_utf8_bytes'] for m in provenance),
      'native_token_lengths':'not_measured_here; run existing trainer preflight on VM with max_length=4096',
      'category_examples':dict(collections.Counter(m['category'] for m in provenance)),
      'actions':dict(collections.Counter(m['expected_action'] for m in provenance)),
      'limitations':['Two or four instantiations of each condition share a template; row count is not independent task count.',
                    'Synthetic validation/test families are development checks, not an independent real-world benchmark.',
                    'No exploitation success, model improvement, or native tokenizer fit is claimed by generation.']}
    (out/'dataset_report.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
