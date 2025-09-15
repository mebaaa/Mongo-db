# Mongo-db



1\. fuzzer.py



This is the main fuzzer script that tests web applications for possible NoSQL Injection vulnerabilities.



Key parts:



Imports \& Payloads

It imports a list of payloads (NOSQLI\_PAYLOADS) from payloads.py.



inject\_payloads\_to\_params

Takes request parameters and appends a payload to each value, so every input field gets tested.



analyze\_response

Looks at the web server’s response and checks for:



Significant size differences compared to a baseline (possible anomaly).



Presence of typical NoSQL error messages (MongoDB, NoSQL, error).



(Indirectly) time delays — if a response takes longer than 5s, it could mean a time-based injection worked.



fuzz\_url

Core fuzzing function:



Makes a baseline request (without payloads).



Iterates through all payloads from NOSQLI\_PAYLOADS.



Sends requests with payloads injected into parameters.



Records anomalies (errors, suspicious differences, or slow responses).



Collects findings in a results list.



Command-line interface



Lets you run it like:



python fuzzer\_Version2.py http://example.com/login --method POST --params "username=admin\&password=1234"





and it will test all parameters for possible NoSQL injection issues.



2\. payloads.py



This file defines payloads that try to exploit NoSQL injection vulnerabilities.



Stored in a list called NOSQLI\_PAYLOADS.



Examples include:



Authentication bypass:



"' OR '1'='1"

"\\" OR \\"1\\"=\\"1"





MongoDB operators:



"{ \\"$ne\\": null }"

"{ $gt: \\"\\" }"





Comment-based bypass attempts:



"admin' --"

"admin\\" --"





Logical operators:



"admin' || '1'=='1"

"anything\\" || 1==1 //"





Time-based injection (detecting via delays):



"1' OR sleep(5000) \&\& 'a'=='a"

"1\\" OR sleep(5000) \&\& \\"a\\"==\\"a"





So this file is essentially just a library of attack strings that the fuzzer cycles through.



How they work together



fuzzer\_Version2.py is the engine that runs the fuzzing process.



payloads\_Version4.py is the dictionary of attacks it uses.



Together, they let you test web apps for NoSQL injection vulnerabilities by:



Sending baseline requests.



Modifying parameters with crafted payloads.



Looking for anomalies, errors, or slow responses that suggest a vulnerability.

