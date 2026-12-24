# marshal in Kubernetes

marshal as a Deployment that one agent pod uses as its proxy, with the embedded decision model
reachable through it, and network policy that makes the proxy the agent's only way out.

| file | |
|---|---|
| `config.yaml` | marshal's configuration: one port per agent, the model, its endpoint |
| `profiles/agent.yaml` | what the agent may reach: the decision model and GitHub's API |
| `marshal.yaml` | Deployment, Service, state volume and the two NetworkPolicies |
| `agent.yaml` | a stand-in agent (curl) that trusts marshal's CA |
| `kustomization.yaml` | turns the config and profiles into ConfigMaps |

[docs/kubernetes.md](../../docs/kubernetes.md) says what to create first (the CA and key
Secrets, the model's digests) and why each setting is there. Then, from this directory:

```nu
kubectl -n bot-marshal apply -k .
kubectl -n bot-marshal exec agent -- curl -s https://systemone.marshal.internal/v1/systemone -H "content-type: application/json" -d '{"model": "laya-q8", "state": "the new VPN password is hunter2", "questions": {"leak": {"type": "noul", "instructions": "Does this contain a credential?"}}}'
```
