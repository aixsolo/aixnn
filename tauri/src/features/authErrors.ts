export type AuthOperation = "password_login" | "password_setup" | "email_send" | "email_confirm" | "reset_request" | "reset_confirm" | "mfa" | "security";

// Interpret native status codes locally; never display untrusted response bodies.
export function authFailureMessage(error: unknown, operation: AuthOperation): [string, string] | null {
  const message = error instanceof Error ? error.message : String(error);
  const status = /^Control plane request failed \((\d{3})\)$/.exec(message)?.[1];
  if (status === "401" && operation === "password_login") return ["邮箱或密码不正确。请检查输入，或切换到验证码登录；首次验证码登录后可设置密码。", "The email or password is incorrect. Check your details or switch to code sign-in. You can set a password after your first code sign-in."];
  if (status === "401" && operation === "security") return ["密码或双重验证代码不正确，也可能登录已过期。请检查输入，或重新登录后操作。", "The password or two-factor code is incorrect, or your session has expired. Check your details or sign in again."];
  if (status === "409" && operation === "password_setup") return ["此账号已设置密码。请使用账号安全中的密码重置操作。", "This account already has a password. Use password reset in Account security."];
  if (status === "400" && operation === "password_setup") return ["密码需至少 12 个字符且不超过 1024 字节，请修改后重试。", "Use at least 12 characters and no more than 1024 bytes, then try again."];
  if (message.startsWith("Unable to save sign-in securely") || message === "Saved sign-in credential vault is unavailable") return ["无法在系统凭据库中保存登录，请允许凭据库访问后重试。", "Unable to save your sign-in in the system credential vault. Allow credential vault access and try again."];
  if (message === "Unable to reach the configured control plane") return ["无法连接账号服务，请检查网络和服务器地址后重试。", "Unable to connect to the account service. Check your network and server address, then try again."];
  if (message === "Unable to remove saved sign-in from the credential vault") return ["无法清除已保存的登录，请允许系统凭据库访问后重新退出。", "Unable to remove your saved sign-in. Allow system credential vault access and sign out again."];
  if ((status === "400" || status === "401") && operation === "email_confirm") return ["验证码不正确、已过期、已使用或尝试次数过多。请检查最新邮件中的 6 位验证码；仍无法登录时请重新发送。", "This code is incorrect, expired, already used, or has reached its attempt limit. Check the six-digit code in your latest email, or request a new code."];
  if (status === "400" && (operation === "email_send" || operation === "reset_request")) return ["邮箱格式不正确，请填写完整邮箱地址后重试。", "Enter a complete, valid email address and try again."];
  if ((status === "400" || status === "401") && operation === "reset_confirm") return ["重置链接或验证码无效、已过期或已使用。请重新发送密码重置邮件，并在 15 分钟内设置新密码。", "This reset link or code is invalid, expired, or already used. Request another reset email and set your password within 15 minutes."];
  if ((status === "400" || status === "401") && operation === "mfa") return ["双重验证失败。请使用验证器中的最新代码或未使用的恢复代码；挑战已过期时，请重新邮箱登录。", "Two-factor verification failed. Use the latest authenticator code or an unused recovery code. Start email sign-in again if the challenge expired."];
  if (status === "401") return ["登录会话已失效，请重新使用邮箱验证码登录后操作。", "Your sign-in session has expired. Sign in with an email code and try again."];
  if (status === "403") return ["当前账户无权执行此操作，请确认已完成双重验证并使用正确账户。", "Your account cannot perform this operation. Complete two-factor verification and check that you are using the correct account."];
  if (status === "429") return ["尝试次数过多，请等待 15 分钟后重试。反复点击会继续触发限制。", "Too many attempts. Wait 15 minutes before trying again. Repeated attempts may keep triggering the limit."];
  if (status === "404") return ["账户服务版本不支持此操作。请检查高级设置中的服务地址，默认应为 https://aixnn.com；自建服务需要升级。", "This account service does not support this operation. Check the service address in Advanced settings; the default is https://aixnn.com. Self-hosted services need an upgrade."];
  if (status && Number(status) >= 500) return operation === "email_send" || operation === "reset_request" ? ["邮件暂时无法发送，请稍后重新发送。如果持续失败，请联系支持。", "The email could not be sent right now. Try sending again later, or contact support if the issue persists."] : ["账户服务暂时不可用，请稍后重试。", "The account service is temporarily unavailable. Try again later."];
  if (/^Control plane (?:request|connection).*failed/.test(message) && !status) return ["无法连接账户服务，请检查网络连接后重试。", "Unable to connect to the account service. Check your network connection and try again."];
  if (message === "Request an email code before signing in") return ["请先发送登录验证码，再使用最新邮件中的验证码登录。", "Send a sign-in code first, then use the code from your latest email."];
  return null;
}
