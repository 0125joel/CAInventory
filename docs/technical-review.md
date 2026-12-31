# Technical review

A test is judged against these ten points once, when it is finished. The design in [test sources](test-sources.md) says what the test should do; this page says whether it does.

The points keep their number (`P01`, `P02`, ...). A number is never reused, so there are gaps.

## How to judge

Each point gets one judgement with its proof:

| Judgement | Meaning |
|---|---|
| Good | There is proof: a file and line, a source, a test or a measurement |
| Not applicable | The point does not apply, with the reason |
| Fault | The test does not do what its design says |

A fault is repaired once and the test is judged again. What is still wrong then is a decision for the maintainer. A situation that the design does not describe is no fault: the result is Review required, with the reason.

## The ten points

- **P01:** The title, the texts and the code promise the same as the design, and the code tests exactly that.
- **P02:** The norm was read at the source and is still current.
- **P09:** The endpoint, API version and fields exist. A missing field, `null` and `false` are told apart.
- **P19:** A Conditional Access policy is read in order: state, who, where, when, what it asks, and whether that works there. See [CONTRIBUTING](../CONTRIBUTING.md#read-a-policy-in-the-order-of-conditional-access).
- **P20:** Policies count together: a block wins and an exclusion wins. When the test cannot decide that, the result is Review required.
- **P28:** Passed only when everything the verdict rests on was read and is right.
- **P29:** Failed only for a proven gap.
- **P32:** The text claims no more than was proven, and agrees with the table and the raw data.
- **P34:** How to fix matches the cause, the test passes afterwards and nobody is locked out.
- **P42:** Passed and Failed each have a test that fails when the logic is wrong.

## Compared with a tenant

Where possible, the answer is first taken from a test tenant by hand, read only. The finished test must give the same answer. Results from a tenant are never committed to this repository.
