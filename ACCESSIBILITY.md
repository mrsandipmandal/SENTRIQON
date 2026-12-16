# Accessibility

We want everyone to be able to use, understand, and contribute to **SENTRIQON**, regardless of ability or the tools they rely on. Accessibility is an ongoing effort in this project, not a one-time checkbox. This document explains our goals, what we expect from contributors, and how you can report any barriers you encounter.

## Priorities

We aim to make SENTRIQON intuitive and usable across different devices and assistive setups. Our current focus areas include:

* **Keyboard navigation:** Ensuring core workflows, forms, and interactive controls can be operated without a mouse.
* **Screen reader clarity:** Using semantic markup, clear labels, and meaningful error messages so screen readers can announce content accurately.
* **Visual readability:** Maintaining readable text contrast, scalable layouts, and avoiding reliance on color alone to convey status or errors.
* **Plain language:** Writing clear documentation and interface copy that is easy to follow.

We use **WCAG 2.1 Level AA** as an aspirational design and development target. We have not yet completed a formal third-party accessibility audit, so this target reflects our ongoing goal rather than a verified conformance claim.

## Contributor expectations

When submitting pull requests that change the user interface, documentation, or user-facing output, contributors are expected to:

* Use semantic HTML or native UI components with proper labels and roles.
* Verify that new interactive elements can be reached and operated using only a keyboard (`Tab`, `Enter`, `Space`, `Esc`).
* Provide descriptive `alt` text for meaningful images and clear text labels for icon-only buttons.
* Include a brief note in the pull request description mentioning how the change was checked for accessibility (for example, keyboard walkthrough or browser DevTools inspection).

## Reporting accessibility issues

If you run into a barrier while using SENTRIQON or need information in an alternative format, please open a report on our [GitHub Issues](https://github.com/mrsandipmandal/SENTRIQON/issues) page.

To help us reproduce and fix the issue quickly, please include:
* What you were trying to do and where it happened (URL, screen, or command).
* What happened versus what you expected to happen.
* Your browser, operating system, and any assistive technology (such as NVDA, VoiceOver, or screen magnification) you were using.

Screenshots or screen recordings are helpful if you have them, but they are completely optional. You never need to disclose personal medical details or a specific disability to report a barrier.

### Severity

Maintainers assign a severity level during triage to help prioritize fixes (you do not need to set this when reporting):

* **Critical:** A barrier completely blocks a user from completing a core task with no practical workaround (for example, an unclickable submit button via keyboard or an inaccessible login flow).
* **Major:** A task can still be completed, but it requires significant extra effort or a difficult workaround (for example, missing form labels or poor focus visibility).
* **Minor:** A usability annoyance or inconsistency that does not block task completion (for example, redundant screen reader announcements or minor contrast issues on secondary text).

### How we respond

* **Acknowledgement:** We aim to acknowledge new accessibility reports within **5 business days**.
* **Updates & Workarounds:** Once reviewed, we will label the issue, share any known workarounds if available, and update the thread as progress is made.
* **Verification:** When a fix is ready, we will notify you in the issue thread so you can test and confirm whether the barrier is resolved before we close the report.

## Ownership and maintenance

Accessibility for SENTRIQON is currently maintained by the repository owner (`@mrsandipmandal`). Responsibilities include triaging accessibility reports, reviewing UI changes for basic keyboard and semantic compliance, and updating this document as the project evolves.

This statement is reviewed at least once every six months or whenever major user-facing features are released. If project maintainership expands or transfers, accessibility oversight will be explicitly assigned in the repository's governance or maintainer notes.

## Supported environments

SENTRIQON is currently tested primarily in modern desktop environments:

* **Browsers:** Latest stable versions of Google Chrome, Mozilla Firefox, and Brave on Linux and Windows.
* **Input methods:** Mouse, trackpad, and standard keyboard-only navigation.

Other combinations—such as mobile screen readers (TalkBack, VoiceOver) or specialized desktop assistive hardware—have not yet been formally evaluated and may have partial support.

## Known limitations

We have not yet conducted a comprehensive accessibility audit across all views and workflows, so some barriers may exist. Currently, automated accessibility testing is not enforced in our CI pipeline, and some dynamic UI updates or data visualizations may lack full screen-reader announcements.

If you encounter a specific limitation not listed here, please report it through our issue tracker so we can document a workaround and track the fix.

## Feedback and improvements

Suggestions on how to improve this `ACCESSIBILITY.md` file or our overall accessibility workflow are always welcome—feel free to open a discussion or pull request. If you are experiencing an active barrier while using the project, please use the **Reporting accessibility issues** process above so it gets triaged promptly.
