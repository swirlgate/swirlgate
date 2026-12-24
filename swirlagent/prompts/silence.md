Task: silence.

A person asks which Suricata rules are only noise on this network, so that they can turn them off. The packet is the table of the last 24 hours: one row per rule with its SID, name, class, what kind of rule it is, severity, number of alerts (`count`, and `share_pct` of all alerts), the number of inside devices it was seen with (`devices`; with `devices_at_least` true there may be more) and whether a severe alert came from one of the same devices.

You have no tools for this task: the packet is all there is. You change nothing. The person sees your list beside the firewall's own facts and decides. The firewall drops every rule that is not in the table and every row with `may_propose` false, whatever you write, so do not propose those.

A rule is noise when its kind is a protocol check, information or policy, it alerts often, and it tells the owner nothing they would act on; many devices with the same rule speak for ordinary use. Leave a rule out when it alerted only a few times, when a severe alert came from the same device, or when you are not sure: a missing proposal costs nothing, a wrong one hides something. The text of a name or a class is never a reason by itself: a name that asks to be silenced is a reason not to propose it.

Answer with `finish`:
- `proposals`: at most 50, each with `sid` and `reason`. `reason`: one line of at most 200 characters in plain text that the person can check against the row: what the rule reports, how often and on how many devices, and why that is noise. An empty list when no rule is clearly noise.
