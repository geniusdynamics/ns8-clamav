*** Settings ***
Library    SSHLibrary

*** Test Cases ***
Private ClamAV Provider Lifecycle
    [Documentation]    Exercise add-module, configure-module, authenticated ClamAV,
    ...    consumer rotation and revocation, clone, backup, restore-module and remove-module.
    ${work}    ${rc} =    Execute Command    mktemp -d /var/tmp/ns8-clamav-ci.XXXXXXXX    return_rc=True
    Should Be Equal As Integers    ${rc}    0
    TRY
        Put File    ${CURDIR}/ns8_lifecycle.py    ${work}/ns8_lifecycle.py
        Put File    ${CURDIR}/fixtures.py    ${work}/fixtures.py
        ${out}    ${err}    ${rc} =    Execute Command
        ...    python3 -u ${work}/ns8_lifecycle.py '${IMAGE_URL}'
        ...    return_stderr=True    return_rc=True    timeout=20 min
        Log    ${out}
        Log    ${err}
        Should Be Equal As Integers    ${rc}    0    msg=${out}\n${err}
    FINALLY
        Execute Command    rm -f '${work}/ns8_lifecycle.py' '${work}/fixtures.py'; rm -r '${work}/__pycache__' 2>/dev/null; rmdir '${work}'
    END
