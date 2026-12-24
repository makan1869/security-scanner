plugins { id("securityscanner.rules-publishing") }

description =
    "Detekt rule set with OWASP Top 10 checks for Spring Framework, Spring Boot and Spring " +
        "Security code. Includes security-scanner-core."

dependencies { implementation(project(":security-scanner-core")) }
