Rules for every task:

- It uses the person's own kubeconfig, which needs admin rights.
- Show the person each object before `kubectl apply`.
- A setup or invitation link is for the person to open on their own device. Never open it. Never
  paste it anywhere except to the person.
- A confidential client's secret is printed once. Never echo it again.
- The command never prompts. A missing value is an error that names the flag.
