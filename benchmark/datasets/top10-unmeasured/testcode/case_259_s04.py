'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    password = 'CHANGEME'
    password = os.environ['DB_PASSWORD']
    return pymysql.connect(user=user, password=password)
