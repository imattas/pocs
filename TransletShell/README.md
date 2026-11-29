# TransletShell

**Asset:** OpenJDK / Java SE (`openjdk/jdk`)  
**Affected Version:** OpenJDK 27+35, 26.0.2.1+1, and 27.0.1.1+4 (explicit opt-out)  
**Severity:** Critical (9.8, proposed; not vendor-validated)  
**CVSS:** CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  
**Weakness:** CWE-502: Deserialization of Untrusted Data  
**CVE:** Not Assigned  
**Vendor Tracking:** S3963620  
**Vendor Status:** Intended behavior / Not classified as a new vulnerability

## Summary

TransletShell documents security-sensitive deserialization behavior within OpenJDK's internal `TemplatesImpl` implementation.

Controlled runtime testing demonstrated arbitrary code execution through XSLTC translet initialization using classes included in the JDK. Execution occurred with the operating-system privileges of the Java process.

Updated JDK releases disable the relevant deserialization functionality by default. Oracle classified the explicitly re-enabled behavior as an intentional compatibility feature rather than a new security vulnerability.

## Steps to Reproduce

1. Establish an isolated Java runtime test environment.
2. Evaluate the documented TemplatesImpl deserialization behavior using a non-executable test fixture.
3. Compare runtime observations between default and explicitly enabled compatibility configurations.

**Observed Result:** The original controlled research demonstrated code execution under the Java process identity when the functionality was enabled. The updated default configuration rejected deserialization with an `UnsupportedOperationException`.

## Affected Code

* `java.xml/com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl.java` — Internal implementation responsible for serialized XSLTC templates and translet lifecycle management.
* `java.xml/jdk/xml/internal/JdkXmlFeatures.java` — Defines configuration controls governing XML processing functionality.

## Preconditions and Limitations

The demonstrated behavior depends on application handling of untrusted serialized Java objects and subsequent template processing.

Updated JDK releases disable TemplatesImpl deserialization by default. The research did not demonstrate a bypass of this protection, privilege escalation, sandbox escape, or exploitation of a production network service.

The proposed CVSS score assumes a remotely accessible, unauthenticated application exposing the relevant functionality. These deployment assumptions were not independently established.

## Impact

Under the demonstrated configuration, arbitrary code execution can occur with the permissions of the Java process, potentially affecting the confidentiality, integrity, and availability of application resources.

The impact is bounded by the application's existing privileges and environmental security controls.

## Vendor Response

The finding was privately reported to Oracle Security Alerts under tracking number `S3963620`.

On November 25, 2026, Oracle determined that the reported behavior was documented and intentional when the compatibility functionality was explicitly enabled.

No CVE was assigned.

## References

* [OpenJDK Source Repository](https://github.com/openjdk/jdk)
* [JDK-8384654](https://bugs.openjdk.org/browse/JDK-8384654)
* [Java 27.0.1 Release Notes](https://www.oracle.com/java/technologies/javase/27-0-1-relnotes.html)
* [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html)
* [OpenJDK Vulnerability Reporting Policy](https://openjdk.org/groups/vulnerability/report)
