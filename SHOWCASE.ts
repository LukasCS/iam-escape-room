  {
    slug: 'iam-escape-room',
    row: 71,
    skill: 'Cloud security (IAM)',
    name: 'IAM Escape Room',
    tagline: 'Six AWS IAM levels built broken on purpose: escape each one, then fix it.',
    summary: [
      'Each level is one real IAM mistake written in Terraform: an Allow with NotAction, PutUserPolicy on every user, a role that trusts anyone and three more. For each one there is an exploit that reaches a flag it should not, a fix in the same Terraform, and a scanner rule that finds the mistake first.',
      'It runs on moto with IAM enforcement turned on, not on real AWS; LocalStack community was tried first and does not enforce IAM. The page replays a recorded run level by level.',
    ],
    kinds: ['learning', 'tool'],
    stack: ['Terraform', 'AWS IAM', 'Python', 'boto3', 'moto'],
    live: { url: 'https://lukascs.github.io/iam-escape-room/', label: 'Watch the recorded escape', embed: true },
    checks: ['30 of 30 checks in one command: 6 of 6 levels escaped while broken, 6 of 6 stopped after the fix, scanner findings 6 then 0.', '8 offline scanner tests. Not run against real AWS.'],
    shots: [
      { file: 'iam-escape-room-1', alt: 'Level 1 in the replay: the NotAction grant, the exploit transcript and the flag it read.' },
      { file: 'iam-escape-room-2', alt: 'Level 4: a role whose trust policy lets anyone assume it.' },
    ],
  },
