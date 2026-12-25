# security-scanner-all

One coordinate that gives you all security-scanner rule sets:

| Rule set | Usage | Rules |
| --- | --- | --- |
| `security-scanner-core` | [usage](../security-scanner-core/README.md) | [rules](../rules/README.md#security-scanner-core) |
| `security-scanner-spring` | [usage](../security-scanner-spring/README.md) | [rules](../rules/README.md#security-scanner-spring) |
| `security-scanner-quarkus` | [usage](../security-scanner-quarkus/README.md) | [rules](../rules/README.md#security-scanner-quarkus) |

It has no code of its own. Use it for codebases that use more than one framework, or when you want
all rules. In other cases, use the module for your framework. Then your reports do not show
unrelated rules.

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-all:0.0.2")
}
```

## Configuration

Each rule set has its own section in your `detekt.yml`. Rules that have the same name in more than
one rule set (for example `SqlInjection`) have separate configuration:

```yaml
security-scanner-core:
  SqlInjection:
    sinkMethods: ['execute', 'executeQuery', 'executeUpdate', 'prepareStatement', 'createQuery', 'createNativeQuery']
security-scanner-spring:
  SqlInjection:
    templateReceiverPattern: '(?i).*(jdbc|template|operations).*'
security-scanner-quarkus:
  SqlInjection:
    clientNames: '(?i).*(pool|client|connection|conn)'
```

To turn off a complete rule set, set `active: false` at the rule set level:

```yaml
security-scanner-quarkus:
  active: false
```
