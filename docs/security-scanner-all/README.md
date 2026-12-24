# security-scanner-all

A single coordinate that brings in every security-scanner rule set:

| Rule set | Usage | Rules |
| --- | --- | --- |
| `security-scanner-core` | [usage](../security-scanner-core/README.md) | [rules](../security-scanner-core/rules.md) |
| `security-scanner-spring` | [usage](../security-scanner-spring/README.md) | [rules](../security-scanner-spring/rules.md) |
| `security-scanner-quarkus` | [usage](../security-scanner-quarkus/README.md) | [rules](../security-scanner-quarkus/rules.md) |

It contains no code of its own. Use it for codebases that mix frameworks, or when you simply want
every rule; otherwise prefer the module for your framework, which keeps unrelated rules out of your
reports.

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-all:0.1.0")
}
```

## Configuration

Each rule set keeps its own section in your `detekt.yml`. Rules with the same name in several rule
sets (e.g. `SqlInjection`) are configured separately:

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

Turn a whole rule set off with `active: false` at the rule set level:

```yaml
security-scanner-quarkus:
  active: false
```
