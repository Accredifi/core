terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "architecture" {
  type    = string
  default = "arm64"
}

variable "zip_path" {
  type        = string
  description = "Path to accredifi-lambda-linux-arm64.zip or the x86_64 equivalent."
}

resource "aws_iam_role" "execution" {
  name = "accredifi-lambda-execution"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "logs" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "verify" {
  function_name    = "accredifi-verify"
  role             = aws_iam_role.execution.arn
  filename         = var.zip_path
  source_code_hash = filebase64sha256(var.zip_path)
  handler          = "bootstrap"
  runtime          = "provided.al2023"
  architectures    = [var.architecture]
  memory_size      = 256
  timeout          = 5
}

resource "aws_iam_policy" "invoke" {
  name = "accredifi-lambda-invoke"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.verify.arn
    }]
  })
}

output "function_arn" {
  value = aws_lambda_function.verify.arn
}
