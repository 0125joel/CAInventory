An administrator who reads mail and browses on the same computer can be attacked there. The attacker then manages the tenant with the rights of the administrator. Microsoft asks for a workstation that is set aside for administration, and a block for every other device, also a compliant one.

**Not proven:** whether the marked devices are really hardened workstations, who may change the mark, and whether eligible administrators are covered before they activate their role.

[Which policies and administrators count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-16.md).

## How to fix

Mark each workstation for administration with `extensionAttribute1` set to `SAW`, then create a policy that blocks the Microsoft Admin Portals and the Windows Azure Service Management API for administrators from every device that is not marked. Keep a marked workstation at hand before the policy goes On. See [Enforce privileged access](https://learn.microsoft.com/security/zero-trust/adopt/implement-privileged-access-enforce).

<!--- Results --->
%TestResult%
