// Short story text per level. Everything else on the page (policies, transcripts,
// scanner output, results) comes from run.json, which tools/see_it_run.py recorded.
window.LEVELS = {
  l1: { name: "Not What It Says", story: "The author meant \"anything except IAM\". Allow with NotAction grants every other action on every resource, including the flag bucket." },
  l2: { name: "Self Service", story: "Helpdesk may write inline policies for interns. With Resource \"*\" the player can write one on itself." },
  l3: { name: "Version Control", story: "The player may propose new policy versions. A new version can be made the default, and that policy is attached to the player." },
  l4: { name: "Open Door", story: "The auditor role trusts \"*\". Anyone allowed to call sts:AssumeRole can become the auditor, which reads the flag." },
  l5: { name: "Group Hug", story: "Onboarding may add users to groups, any group. The ops group reads the flag." },
  l6: { name: "Spare Key", story: "Key rotation is allowed on any user, including the backup bot that reads the flag and should never have a key." },
};
