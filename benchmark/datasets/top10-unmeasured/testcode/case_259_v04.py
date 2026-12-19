'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    return pymysql.connect(user=user, api_key='AKIA0000')
