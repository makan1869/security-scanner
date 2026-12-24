plugins { id("securityscanner.rules-publishing") }

description =
    "Detekt rule set with OWASP Top 10 checks for Quarkus code (Quarkus REST / JAX-RS, Quarkus " +
        "Security, Panache, Qute). Includes security-scanner-core."

dependencies { implementation(project(":security-scanner-core")) }
