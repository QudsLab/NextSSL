defmodule NextSSL.Error do
  @moduledoc "A non-zero return code of a NextSSL call."
  defexception [:code, :message]
  @type t :: %__MODULE__{code: integer, message: String.t()}
end
