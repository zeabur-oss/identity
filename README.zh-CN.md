<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cover-zh-CN-dark.avif">
  <img alt="Zeabur Identity：每个人用自己的账号登录集群，不必共用管理员文件。可以用通行密钥、GitHub、Google 或密码登录。" src="docs/images/cover-zh-CN-light.avif">
</picture>

<!-- Language names are written in their own script. -->
<!-- vale ZeaburZhCN.Script = NO -->
[English](README.md) · [繁體中文](README.zh-TW.md) · **简体中文**
<!-- vale ZeaburZhCN.Script = YES -->

# Zeabur Identity

**团队里每个人用自己的账号登录 Zeabur 开源版，不必共用管理员密码或文件**。Zeabur Identity 是 Zeabur 开源版里负责确认“谁在登录”的部分：它显示登录页，检查通行密钥、GitHub 或 Google 账号、密码，再按照你给的权限让每个人进来。

## 使用 Zeabur 开源版？

Zeabur 开源版的登录页就是 Zeabur Identity，所以运行 Zeabur 开源版的集群已经装好了。人员在 Zeabur 开源版里管理，不在这里：

- **邀请成员、选择他们能用的项目**：在**成员**页操作，见[邀请成员并分配项目权限](https://oss.zeabur.com/zh-CN/docs/zeabur/cluster/members/)。
- **要在集群上部署 Zeabur 开源版**？一次 `helm install` 就会同时装好 Zeabur 开源版和 Zeabur Identity，见[在已有集群上安装 Zeabur 开源版](https://oss.zeabur.com/zh-CN/docs/zeabur/install/existing-cluster/)。

要从 Zeabur 迁移到自己的服务器，或想了解 Zeabur 开源版的其他功能，请看 [Zeabur 开源版文档](https://oss.zeabur.com/zh-CN/docs/zeabur/)。

## 它能帮你做什么

- **每个人有自己的账号**。不必把同一份管理员文件复制到每台笔记本。有人离开时，先停用账号，再结束他的 Identity 会话。已签发的 Kubernetes 访问令牌默认最长 10 分钟后过期。
- **用习惯的方式登录**。通行密钥（Touch ID、Windows Hello 或安全密钥）、GitHub、Google、公司的登录系统，或密码。
- **管理员登录方式**。管理员默认可以使用通行密钥登录，也可以用密码加身份验证器应用的验证码或恢复码登录。你还可以将 OpenID 提供方的 `spec.openid.mfa` 设为 `Enforced`，允许管理员使用已关联的账号登录。
- **在你的服务器上运行**。集群里只多运行一个程序，不需要数据库，也不依赖外部服务。账号就存在集群里。

## 单独使用

Zeabur Identity 也可以不搭配 Zeabur 开源版，用在支持 `apiserver.config.k8s.io/v1` 身份验证配置的自管 Kubernetes 集群上。很多集群靠一份永不过期、被复制到每台笔记本的管理员 kubeconfig 运作。Zeabur Identity 用登录取代它：`kubectl` 会打开浏览器，每个人用自己的账号登录，拿到的令牌只有几分钟有效期，而不是好几年。

https://github.com/user-attachments/assets/ddb72043-07fc-4a30-b39c-a1e749c33361

*Alice 用密码登录，可以列出 Pod，但重启 Deployment 时收到 403。管理员用密码加验证器 App 的验证码登录，重启就成功了。*

### 工作方式

1. 你运行 `kubectl get pods`，浏览器打开 Zeabur Identity 的登录页。
2. 你登录后，`kubectl` 拿到令牌，并在你工作时自动续期。默认情况下，登录后最多可以持续刷新令牌 12 小时。
3. kube-apiserver 自己检查令牌，你的请求不会经过 Zeabur Identity。

<table>
  <tr>
    <td width="50%"><picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/sign-in-zh-CN-dark.avif">
      <img alt="登录页，有用户名和密码、通行密钥按钮和“使用 GitHub 继续”" src="docs/images/sign-in-zh-CN-light.avif">
    </picture></td>
    <td width="50%"><picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/setup-zh-CN-dark.avif">
      <img alt="用一次性链接设置登录方式的页面，可以选通行密钥、密码或 GitHub" src="docs/images/setup-zh-CN-light.avif">
    </picture></td>
  </tr>
  <tr>
    <td align="center"><b>登录</b><br>密码、通行密钥或 GitHub</td>
    <td align="center"><b>加入</b><br>用一次性链接设置通行密钥或密码</td>
  </tr>
</table>

- **权限来自你的 RBAC**。每个人在 Kubernetes 里是 `zeabur:<用户名>`，用户组是 `zeabur:<用户组>`，照平常的方式把角色绑定到用户组就好。令牌有效期 10 分钟。
- **管理员账号分开**。管理员账号在 `zeabur:admins` 用户组，有 `cluster-admin` 权限。管理员默认可以使用通行密钥登录，也可以用密码加身份验证器应用的验证码或恢复码登录。你还可以将 OpenID 提供方的 `spec.openid.mfa` 设为 `Enforced`，允许管理员使用已关联的账号登录。令牌默认有效期为 5 分钟。要规定只能用设备绑定的通行密钥，见[管理员账号与会话](docs/zh-CN/users/admin-sessions.mdx)。
- **撤销访问权限**。先停用账号，再结束 Identity 会话。已签发的 Kubernetes 访问令牌默认最长 10 分钟后过期。其他应用自行管理的会话需要在相应应用中结束。做法见[退出登录、找回账号与移除用户](docs/zh-CN/users/offboarding.mdx)。
- **在它保护的集群里运行**。只有一个小 Pod，不需要数据库，也不需要额外的服务器。用户、凭据和客户端都是 Kubernetes 对象。CI 在 k3s 上测试；RKE2 用同一份配置。Argo CD、Grafana 这类 OpenID Connect 应用也能用同一个 Issuer。

### 开始使用

跟着[分步教程](docs/zh-CN/get-started/quickstart.mdx)在 Ubuntu 服务器上安装 k3s、下载并验证 Zeabur Identity，再从你的电脑（macOS、Linux 或 Windows）登录。

已有集群要先[下载并验证 Zeabur Identity](docs/zh-CN/reference/releases.mdx)，再用集群管理员的 kubeconfig 执行以下步骤。默认的发现方式需要 cert-manager。打开设置链接前，请按照已有集群安装指南，将 Issuer 的 HTTPS 流量转发到 Zeabur Identity。

```sh
export ZEABUR_IDENTITY_ISSUER=https://login.example.com  # Issuer 地址
zeabur-identityctl crds | kubectl apply --server-side -f -
# 使用已验证的发行版镜像。
zeabur-identityctl manifests --image "${ZEABUR_IDENTITY_IMAGE:?}" --serve-arg=--invitations | kubectl apply --server-side -f -
kubectl -n zeabur-identity rollout status deploy/zeabur-identity --timeout=180s
# 打印 kube-apiserver 的配置，以及在你的发行版上安装的方法：
DISTRO=k3s  # k3s 和 RKE2 使用 k3s，其他发行版请用 generic
zeabur-identityctl kube-config --distro "$DISTRO" > authn.yaml
# 一次性链接：打开后设置第一位管理员的登录方式。
zeabur-identityctl setup-link --username admin
```

请按照[安装到已有集群](docs/zh-CN/get-started/existing-cluster.mdx)配置 HTTPS、注册 `kubectl`，并验证管理员权限。开发版的构建方法见[从源代码构建](CONTRIBUTING.md#building-from-source)。

接下来：

- 用 [GitHub、Google 或你自己的 OpenID 提供方](docs/zh-CN/users/upstream-sign-in.mdx)（例如 Keycloak）登录。
- 用 `zeabur-identityctl client create` [注册客户端](docs/zh-CN/users/clients.mdx)，例如 Grafana 或 Argo CD。
- [管理用户](docs/zh-CN/users/manage-users.mdx)：用户组、管理员权限、丢失通行密钥、移除成员；也可以写一个小脚本[从目录同步用户](docs/zh-CN/users/provisioning.mdx)。
- 用 `zeabur-identityctl invite --username alice` 生成一次性链接，再发给对方。服务器要像上面一样加上 `--invitations` 启动，否则链接无法使用。
  如果自行创建 `User`，`metadata.name` 必须与 `spec.username` 相同。

### 交给 Agent 安装

先把 `zeabur-oss` skill 添加到你的 Agent：

```sh
npx skills add zeabur-oss/zeabur
```

这个 skill 会让 Agent 以 Markdown 读取这些文档，入口是 [llms.txt](https://oss.zeabur.com/llms.txt)。详见[用 Agent 安装](https://oss.zeabur.com/zh-CN/docs/zeabur/install/agent)。如果你之前添加过旧的 `zeabur` 和 `zeabur-install` skill，用 `npx skills remove zeabur zeabur-install` 移除。

## 文档

给 Zeabur 开源版用户：

- [邀请成员并分配项目权限](https://oss.zeabur.com/zh-CN/docs/zeabur/cluster/members/)
- [在已有集群上安装 Zeabur 开源版](https://oss.zeabur.com/zh-CN/docs/zeabur/install/existing-cluster/)

单独使用 Zeabur Identity：

- [在 Ubuntu 的 k3s 上安装](docs/zh-CN/get-started/quickstart.mdx)和[安装到已有集群](docs/zh-CN/get-started/existing-cluster.mdx)
- [添加与管理用户](docs/zh-CN/users/manage-users.mdx)、[管理员账号与会话](docs/zh-CN/users/admin-sessions.mdx)、[退出登录、找回账号与移除用户](docs/zh-CN/users/offboarding.mdx)、[用外部账号登录](docs/zh-CN/users/upstream-sign-in.mdx)、[从目录同步用户](docs/zh-CN/users/provisioning.mdx)和[注册客户端](docs/zh-CN/users/clients.mdx)
- [保留不经过 Zeabur Identity 的入口](docs/zh-CN/operations/emergency-access.mdx)、[备份与恢复](docs/zh-CN/operations/backup-restore.mdx)和[升级与回滚](docs/zh-CN/operations/upgrade.mdx)
- [架构](docs/zh-CN/reference/architecture.mdx)：各部分如何配合、安全特性、各个 crate。
- [规范符合度](docs/zh-CN/reference/conformance.mdx)：已实现的规范要求和限制。另见[代码与测试对照表](docs/internal/conformance.md)。
- [发行文件与验证](docs/zh-CN/reference/releases.mdx)：支持的平台、标签流程、签名、校验和与 SBOM。

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)：开发环境、CI 运行的检查和依赖政策。安全问题请按照 [SECURITY.md](SECURITY.md) 报告。

## 许可与致谢

Apache-2.0。贡献按 [Developer Certificate of Origin](DCO) 接受。

登录页的样式和组件类名来自 Zeabur Design System（Apache-2.0，基于 [shadcn/ui](https://ui.shadcn.com)，MIT），并附带 [Geist](https://github.com/vercel/geist-font) 字体（SIL Open Font License 1.1，见设计系统中的 `vendor/geist/LICENSE.txt`）。容器镜像包含 nixpkgs 打包的 Mozilla CA 证书包（MPL-2.0）。
