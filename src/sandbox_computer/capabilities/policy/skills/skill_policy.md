# policy

Describe a threat profile without creating an environment, configuring a model or
changing host state. Available means implemented within the listed assumptions,
not independent security certification. A host harness retaining unrelated host
tools remains outside the guest's protection boundary.

Argument: `--profile installer|automation|hostile-guest` (default installer).
`lib.policy(profile)` returns the same typed PolicyReport as the CLI.

```sh
sandbox-computer policy --profile automation
```

The report states availability, network choices, credential policy, assumptions,
enforced boundaries, limitations and next step. Inspect these before select/launch
or acquire with that explicit profile. Installer permits ordinary experiments;
automation requires disclosed prepared offline Linux QEMU/QGA. Hostile-guest
containment is unavailable and cannot become eligible through inventory claims.

Reading an unavailable profile is a successful description with available=false;
requesting it for an environment fails. Unknown names fail with unknown-profile.
Named failures use JSON stderr/exit1; invalid invocation exits2. No model or
provider is required to read profiles. This command writes no files.
