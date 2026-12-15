variable "endpoint" {
  description = "Empty for real AWS. For the moto stand-in: http://localhost:5055"
  type        = string
  default     = ""
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name" {
  type    = string
  default = "escape-room"
}

variable "fixed" {
  description = "Levels to build in their fixed form, for example [\"l1\",\"l4\"]."
  type        = list(string)
  default     = []
}

variable "flag_seed" {
  description = "Changes every flag. Set your own so flags are not guessable from this file."
  type        = string
  default     = "change-me"
}
