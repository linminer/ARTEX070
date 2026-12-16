import { mergePatch, setSlice } from "@/lib/reducers/slice";

export type LoginForm = {
  password: string;
  agreed: boolean;
};

export type LoginTerms = {
  open: boolean;
  readToEnd: boolean;
};

export type LoginStatus = {
  checking: boolean;
  submitting: boolean;
  error: string;
};

// Single sign-on availability, read from /auth/status. enforced hides the
// password form; showPassword re-reveals it for a break-glass sign-in.
export type LoginSso = {
  enabled: boolean;
  enforced: boolean;
  showPassword: boolean;
};

export type LoginPageState = {
  form: LoginForm;
  terms: LoginTerms;
  status: LoginStatus;
  sso: LoginSso;
};

export type LoginPageAction =
  | { type: "formChanged"; patch: Partial<LoginForm> }
  | { type: "termsChanged"; patch: Partial<LoginTerms> }
  | { type: "termsAgreed" }
  | { type: "statusCheckFailed"; error: string }
  | { type: "statusChecked" }
  | { type: "ssoChanged"; patch: Partial<LoginSso> }
  | { type: "validationFailed"; error: string }
  | { type: "submitStarted" }
  | { type: "submitFailed"; error: string }
  | { type: "submitFinished" };

export const initialLoginPageState: LoginPageState = {
  form: { password: "", agreed: false },
  terms: { open: false, readToEnd: false },
  status: { checking: true, submitting: false, error: "" },
  sso: { enabled: false, enforced: false, showPassword: false },
};

function withStatus(state: LoginPageState, patch: Partial<LoginStatus>): LoginPageState {
  return setSlice(state, "status", mergePatch(state.status, patch));
}

export function loginPageReducer(state: LoginPageState, action: LoginPageAction): LoginPageState {
  switch (action.type) {
    case "formChanged":
      return setSlice(state, "form", mergePatch(state.form, action.patch));
    case "termsChanged":
      return setSlice(state, "terms", mergePatch(state.terms, action.patch));
    case "termsAgreed":
      return { ...state, form: { ...state.form, agreed: true }, status: { ...state.status, error: "" } };
    case "ssoChanged":
      return setSlice(state, "sso", mergePatch(state.sso, action.patch));
    case "statusCheckFailed":
    case "validationFailed":
    case "submitFailed":
      return withStatus(state, { error: action.error });
    case "statusChecked":
      return withStatus(state, { checking: false });
    case "submitStarted":
      return withStatus(state, { submitting: true, error: "" });
    case "submitFinished":
      return withStatus(state, { submitting: false });
  }
}
