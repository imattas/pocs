# BadNode — Redis Vector Set HNSW Use-After-Free

**Asset:** Redis (`redis/redis`)  
**Affected Version:** Redis 8.10.3 (`1a2574ce`), Redis unstable (`68d9a2d`)  
**Severity:** Critical (9.8)  
**CVSS:** CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  
**Weakness:** CWE-416: Use After Free  
**CVE:** Not Assigned  
**Related Issue:** redis/redis#15385  
**Related Patch:** redis/redis#15456

## Summary

BadNode is a reported memory-corruption vulnerability in the Redis Vector Set implementation caused by insufficient validation of HNSW graph node identifiers during deserialization.

Duplicate node identifiers compromise graph integrity, allowing inconsistent relationships between nodes. Subsequent graph operations can leave dangling references to freed memory, resulting in a use-after-free condition.

Controlled laboratory testing reportedly demonstrated arbitrary memory access and remote code execution under specific server configurations.

## Steps to Reproduce

1. Establish an isolated test environment using an affected Redis build.
2. Evaluate HNSW deserialization using a malformed graph-validation regression fixture.
3. Compare graph-validation and memory-safety results between the affected implementation and the proposed patched implementation.

**Observed Result:** The original research reports acceptance of malformed graph data, subsequent use-after-free behavior, and arbitrary code execution under specific configurations. The proposed patch reportedly rejects duplicate node identifiers while preserving legitimate serialization round trips.

## Affected Code

* `modules/vector-sets/hnsw.c` — Insufficient validation of node identifier uniqueness and graph integrity during HNSW deserialization.
* `modules/vector-sets/vset.c` — Vector Set operations that consume graph references affected by the memory-safety defect.

## Preconditions and Limitations

The demonstrated impact depends on Redis configuration, network accessibility, authentication, and command authorization.

The original research reports successful code execution across multiple runtime configurations, including:

* glibc malloc
* jemalloc 5.3.0
* glibc 2.39–2.44
* Redis unstable
* Official Redis 8.10.3 container image

Full code execution was not demonstrated under the default debug configuration. The reported impact under that configuration is limited to memory corruption and denial of service.

No independent container escape or operating-system privilege escalation was demonstrated. Execution remains bounded by the Redis process's existing permissions.

## Impact

BadNode can compromise Redis process memory integrity, potentially resulting in:

* Denial of service
* Arbitrary memory disclosure
* Arbitrary memory modification
* Remote code execution under specific configurations

Successful code execution could compromise the confidentiality, integrity, and availability of resources accessible to the Redis process.

The proposed CVSS 9.8 rating applies to the reported unauthenticated remote code execution scenario. The availability-only scenario carries a proposed CVSS score of 7.5.

## Remediation

* Reject duplicate HNSW node identifiers during deserialization.
* Validate graph relationships and reference integrity.
* Ensure node deletion cannot leave dangling references.
* Implement regression tests for malformed serialized Vector Set data.
* Enforce appropriate authentication, ACLs, and network restrictions.
* Apply the upstream security fix when available.

## References

* [Redis Source Repository](https://github.com/redis/redis)
* [Redis Issue #15385](https://github.com/redis/redis/issues/15385)
* [Redis Pull Request #15456](https://github.com/redis/redis/pull/15456)
* [CWE-416: Use After Free](https://cwe.mitre.org/data/definitions/416.html)
* [Redis Security Documentation](https://redis.io/docs/latest/operate/oss_and_stack/management/security/)
