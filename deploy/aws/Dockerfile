# The Construct runtime as a Lambda container image. Build context: the repository root.
FROM public.ecr.aws/lambda/python:3.13
COPY pyproject.toml README.md LICENSE NOTICE /tmp/build/
COPY src /tmp/build/src
RUN pip install --no-cache-dir "/tmp/build[aws]" --target "${LAMBDA_TASK_ROOT}" && rm -rf /tmp/build
CMD ["atp.construct.aws.lambda_handler"]
