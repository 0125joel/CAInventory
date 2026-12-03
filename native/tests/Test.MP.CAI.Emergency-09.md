Microsoft recommends the .onmicrosoft.com domain for an emergency account's UPN, separate from being cloud-only (Emergency-02): that domain cannot be federated and does not depend on DNS, so it keeps working if an outage in your own domain or federation is exactly the reason you need break-glass. A cloud-only account can still have a UPN on your custom domain and then misses that independence.

**Review question:** Does this emergency account have a UPN on the .onmicrosoft.com domain?

<!--- Results --->
%TestResult%
