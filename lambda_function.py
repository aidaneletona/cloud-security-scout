import project

def lambda_handler(event, context):
    report = project.main()
