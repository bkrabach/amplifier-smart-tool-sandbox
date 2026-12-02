# Sandbox vision

People and agents should be able to acquire the right isolated computer for a task as easily as they acquire a tool. They should be able to experiment, test real installation experiences, develop software, and run autonomous work without unnecessarily modifying their own computers. The same capability should be accessible to humans, applications and agents across harnesses, regardless of which model or agent system they use.

A developer asks for a clean Mac to test the installation experience a new user will actually encounter. Sandbox makes the baseline's preparation visible, opens a fresh desktop, and lets the developer run the installer. The developer can discard the experiment, preserve a failure, or set the computer aside and return to the same work later. People and agents can continue an authorized environment without reconstructing the original conversation.

An agent asks for a place to try unfamiliar dependencies or experimental code. Sandbox selects an environment that satisfies its access and isolation requirements, stages only authorized inputs, and returns reviewable outputs. Work is not automatically applied to the host. An environment that cannot enforce a required restriction is not an acceptable substitute.

## Fundamental assumptions

Hardware, guest OS and provider capabilities differ. Isolation is not a binary property; workspace separation, containers, VMs and emulation provide different guarantees. Model judgment can help select and prepare an environment but cannot establish a security guarantee. Provisioning and verification are different acts.

## Choices

Make useful local environments available without a paid service requirement. Adapt to the hardware people have and expose material differences in fidelity and protection. Support interactive work, repeatable fresh starts and continuity across sessions. Keep the capability portable across applications and agent harnesses, with human judgment focused on the experiment and its results.

## Bets to test

Reusable prepared environments can make clean OS testing practical enough for everyday use. A common experience can span providers while making their limitations clear. Intelligent assistance can reduce the expertise and attention needed to choose an appropriate environment. These bets should earn their place through faster useful results, faithful tests, dependable recovery and less human rescue.

## Non-goals

A new hypervisor, unrestricted malware analysis, a universal physical-hardware emulator, automatic paid cloud usage, mandatory Amplifier runtime, or automatic adoption of guest outputs on the host.
