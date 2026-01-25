"""AWS WAF Profile"""
PROFILE = {
    "vendor": "aws_waf",
    "name": "AWS WAF",
    "description": "Rule-based with managed rules",
    "primary_techniques": ["random_case", "alternate_case", "space_to_multiple"],
    "secondary_techniques": ["url_encode", "mysql_bang_comment", "space_to_plus"],
    "chains": [["random_case", "space_to_multiple"], ["url_encode", "alternate_case"]],
    "weaknesses": ["Case manipulation not well handled", "Multiple spaces bypass", "Simple encoding bypass"],
    "difficulty": 5,
    "signatures": {
        "headers": ["x-amzn-requestid", "x-amz-apigw-id", "x-amzn-trace-id"],
        "cookies": ["awselb", "awsalb", "awsalbcors"],
        "body": ["aws", "request blocked"],
    },
}
