# AuthOps Detection Rules

All rules implement `com.authops.backend.detection.DetectionRule` and are auto-registered in `DetectionRuleRegistry`.

| Rule ID | Name | Default Severity | Trigger Condition |
| --- | --- | --- | --- |
| `BRUTE_FORCE_001` | Account Brute-Force Detection | `HIGH` | `>= 10` failed logins for same `(realm, username)` within `5m` |
| `PASSWORD_SPRAY_001` | Password Spraying Detection | `HIGH` | `>= 20` distinct failed accounts from same `ipAddress` within `5m` |
| `FAILURE_SPIKE_001` | Authentication Failure Spike | `MEDIUM` | `>= 50` global failures in `5m` (and `>= 2.0x` historical baseline when `>= 3` windows exist) |
| `IMPOSSIBLE_TRAVEL_001` | Impossible Travel Detection | `MEDIUM` | Successful login > 500 km at > 900 km/h from previous public IP location (caveated for VPN/proxy) |
| `SESSION_ANOMALY_001` | Unusual Login Frequency | `LOW` | `>= 15` successful logins for same `(realm, username)` within `5m` |
